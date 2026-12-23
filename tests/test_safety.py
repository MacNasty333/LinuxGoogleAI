"""Tests for SafetyGuard, BackupManager rollback, and AuditLogger."""

from __future__ import annotations

import json
import os
from pathlib import Path

from cis_agent.safety.audit_log import AuditLogger
from cis_agent.safety.backup import BackupManager
from cis_agent.safety.guard import SafetyGuard, classify_command


def test_classify_command_risk_levels() -> None:
    assert classify_command("uname -a") == "read_only"
    assert classify_command("systemctl is-active auditd") == "read_only"
    assert classify_command("systemctl disable ssh") == "service_control"
    assert classify_command("ufw default deny incoming") == "firewall_or_ssh"
    assert classify_command("tee /etc/sudoers.d/hardening") == "privilege_or_pam"
    assert classify_command("sysctl -w net.ipv4.ip_forward=0") == "config_write"


def test_audit_mode_blocks_writes_and_logs(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "logs", "sess_test")
    bm = BackupManager(tmp_path / "backups")
    guard = SafetyGuard(mode="audit", audit_logger=logger, backup_manager=bm)

    res = guard.execute("ufw enable", control_id="4.1.1", allow_write=True, force_os_check=False)
    assert res.status == "blocked"
    assert res.risk_category == "firewall_or_ssh"

    lines = logger.log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["event_type"] == "command_blocked"
    assert rec["control_id"] == "4.1.1"


def test_destructive_command_always_blocked(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "logs", "sess_danger")
    bm = BackupManager(tmp_path / "backups")
    guard = SafetyGuard(
        mode="remediate",
        audit_logger=logger,
        backup_manager=bm,
        approval_cb=lambda _req: True,
    )
    res = guard.execute("rm -rf /", allow_write=True, force_os_check=False)
    assert res.status == "blocked"


def test_plan_mode_dry_run_and_user_denial(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "logs", "sess_plan")
    bm = BackupManager(tmp_path / "backups")
    guard = SafetyGuard(
        mode="plan",
        audit_logger=logger,
        backup_manager=bm,
        approval_cb=lambda _req: False,
    )
    res = guard.execute("systemctl disable ssh", allow_write=True, force_os_check=False)
    assert res.status == "dry_run"

    guard.set_mode("remediate")
    res2 = guard.execute("systemctl disable ssh", allow_write=True, force_os_check=False)
    assert res2.status == "denied"


def test_backup_and_rollback_restore_exact_content(tmp_path: Path) -> None:
    cfg_file = tmp_path / "sshd_config"
    cfg_file.write_text("PermitRootLogin yes\n", encoding="utf-8")
    new_file = tmp_path / "new_dropin.conf"

    bm = BackupManager(tmp_path / "backups")
    bm.snapshot_files("s1", "5.2.1", [cfg_file, new_file])

    cfg_file.write_text("PermitRootLogin no\n", encoding="utf-8")
    new_file.write_text("X11Forwarding no\n", encoding="utf-8")

    rb = bm.rollback("s1", "5.2.1")
    assert rb["status"] == "ok"
    assert cfg_file.read_text(encoding="utf-8") == "PermitRootLogin yes\n"
    assert not new_file.exists()
    assert os.path.exists(cfg_file)


def test_classify_read_only_cis_audit_patterns() -> None:
    # Quoted regex with 'install' and '|' inside single quotes must stay read_only
    assert (
        classify_command("modprobe --showconfig | grep -P -- '\\b(install|blacklist)\\h+cramfs\\b'")
        == "read_only"
    )
    # Harmless /dev/null and fd redirections must stay read_only
    assert classify_command('dpkg-query -s ufw &>/dev/null && echo "ufw is installed"') == "read_only"
    assert classify_command('grep "apparmor=0" /etc/default/grub.d/apparmor.cfg 2>/dev/null') == "read_only"
    assert classify_command("sshd -T 2>/dev/null | awk '$1 == \"include\" {print $2}'") == "read_only"
    assert (
        classify_command("auditctl -l | grep -Ps -- '^\\h*[^#\\n\\r]+\\h*\\/usr\\/sbin\\/usermod'")
        == "read_only"
    )
    # Multi-line read-only bash audit script
    script = """#!/usr/bin/env bash
{
   l_mod_name="cramfs" l_mod_type="fs"
   while IFS= read -r l_mod_path; do
      if [ -d "$l_mod_path/$l_mod_name" ] && [ -n "$(ls -A "$l_mod_path/$l_mod_name")" ]; then
         printf '%s\\n' "$l_mod_name exists in $l_mod_path"
      fi
   done < <(readlink -e /usr/lib/modules/**/kernel/$l_mod_type || true)
}
"""
    assert classify_command(script) == "read_only"


def test_classify_rejects_writes_hidden_in_scripts_or_substitutions() -> None:
    # Command substitution inside double quotes MUST still be caught
    assert classify_command('echo "$(rm -rf /tmp/foo)"') != "read_only"
    assert classify_command("echo `touch /etc/evil`") == "config_write"
    # Multi-line bash script with a real write MUST still be non-read_only
    bad_script = """#!/usr/bin/env bash
{
   l_x="1"
   echo "bad" > /etc/test.conf
}
"""
    assert classify_command(bad_script) == "config_write"
    # Mutating modprobe / gsettings / crontab / xargs rm MUST NOT be read_only
    assert classify_command("modprobe cramfs") == "privileged_other"
    assert classify_command("gsettings set org.gnome.desktop.screensaver lock-enabled true") == "config_write"
    assert classify_command("crontab -e") == "config_write"
    assert classify_command("find /tmp -type f | xargs rm -f") == "privileged_other"
    assert classify_command("passwd -l root") == "privilege_or_pam"
    # Arithmetic (( > 0 )), read-only find -exec, apt list, and useradd -D
    assert classify_command("if (( 2 > 0 )); then echo ok; fi") == "read_only"
    assert classify_command("find /boot -type f -name 'grub.cfg' -exec grep -Ph '^linux' {} +") == "read_only"
    assert classify_command("find /tmp -type f -exec rm -f {} +") != "read_only"
    assert classify_command("apt list --upgradable") == "read_only"
    assert classify_command("useradd -D | grep INACTIVE") == "read_only"
    assert classify_command("useradd eviluser") == "privilege_or_pam"

