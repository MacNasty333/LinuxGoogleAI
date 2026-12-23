"""Idempotent Level 1 Workstation baseline checker and applier.

Scope matches ONLY the controls implemented/verified on this Ubuntu 26.04 LTS
host (from docs/hardening_checklist.md, /var/lib/cis-agent/logs/, and live /etc/).
Intentionally skipped controls (squashfs, usb_storage, SSH 5.1, PAM 5.3.3.x,
PASS_MAX_DAYS) are reported as SKIPPED and never modified.
"""

from __future__ import annotations

import grp
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Literal

from cis_agent.config import Settings, load_settings
from cis_agent.runtime import AgentRuntime

Status = Literal["PASS", "FAIL", "CHANGED", "SKIPPED"]

BANNER_TEXT = "Authorized uses only. All activity may be monitored and reported.\n"
JOURNALD_CONF_TEXT = "[Journal]\nStorage=persistent\nCompress=yes\nSystemMaxUse=500M\n"


@dataclass
class ControlResult:
    control_id: str
    title: str
    status: Status
    detail: str = ""
    high_risk: bool = False


@dataclass
class ControlSpec:
    control_id: str
    title: str
    handler: Callable[["BaselineRunner", bool], ControlResult]
    high_risk: bool = False


def _run_cmd(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def _is_root() -> bool:
    return os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0


def _atomic_write_text(
    path: Path,
    content: str,
    *,
    mode: int = 0o644,
    uid: int = 0,
    gid: int = 0,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        if _is_root():
            os.chown(tmp_name, uid, gid)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _pkg_installed(pkg: str) -> bool:
    res = _run_cmd(["dpkg-query", "-W", "-f=${Status}", pkg])
    return res.returncode == 0 and res.stdout.strip() == "install ok installed"


def _service_state(unit: str) -> tuple[str, str]:
    en = _run_cmd(["systemctl", "is-enabled", unit]).stdout.strip() or "unknown"
    ac = _run_cmd(["systemctl", "is-active", unit]).stdout.strip() or "unknown"
    return en, ac


def _sysctl_live(key: str) -> str | None:
    res = _run_cmd(["sysctl", "-n", key])
    if res.returncode != 0:
        return None
    return res.stdout.strip()


def _parse_kv_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip()
    return values


def _upsert_kv_content(existing: str, key: str, value: str, *, sep: str = " = ") -> str:
    """Idempotently set `key = value`, removing blank/duplicate entries for `key`."""
    lines = existing.splitlines()
    out: list[str] = []
    replaced = False
    key_re = re.compile(rf"^\s*{re.escape(key)}\s*=")
    for raw in lines:
        if key_re.match(raw):
            if not replaced:
                out.append(f"{key}{sep}{value}")
                replaced = True
            continue
        out.append(raw)
    if not replaced:
        out.append(f"{key}{sep}{value}")
    # Collapse excess leading/consecutive blank lines cleanly
    cleaned: list[str] = []
    for line in out:
        if not line.strip() and (not cleaned or not cleaned[-1].strip()):
            continue
        cleaned.append(line)
    return "\n".join(cleaned).strip() + "\n"


def _stat_info(path: Path) -> tuple[int, str, str] | None:
    if not path.exists():
        return None
    st = path.stat()
    mode = stat.S_IMODE(st.st_mode)
    user = pwd.getpwuid(st.st_uid).pw_name
    group = grp.getgrgid(st.st_gid).gr_name
    return mode, user, group


class BaselineRunner:
    """Deterministic check/apply runner for the consolidated L1 Workstation baseline."""

    def __init__(
        self,
        rt: AgentRuntime,
        *,
        apply: bool = False,
        confirm_firewall: bool = False,
        interactive_confirm: Callable[[str], bool] | None = None,
    ) -> None:
        self.rt = rt
        self.apply = apply
        self.confirm_firewall = confirm_firewall
        self.interactive_confirm = interactive_confirm
        self._backed_up: set[str] = set()
        self._firewall_approved: bool | None = True if confirm_firewall else None

    def _ensure_backup(self, control_id: str, path: Path) -> None:
        key = str(path)
        if key in self._backed_up:
            return
        self.rt.backup_manager.snapshot_files(self.rt.session_id, control_id, [path])
        self._backed_up.add(key)

    def _approve_firewall(self, summary: str) -> bool:
        if self._firewall_approved is not None:
            return self._firewall_approved
        if self.interactive_confirm is None:
            self._firewall_approved = False
            return False
        ok = self.interactive_confirm(summary)
        self._firewall_approved = ok
        return ok

    def _require_root(self, control_id: str, title: str, detail: str) -> ControlResult:
        return ControlResult(control_id, title, "FAIL", f"{detail} (re-run with sudo to apply)")

    def _log(self, res: ControlResult) -> None:
        self.rt.audit_logger.log(
            f"baseline_{res.status.lower()}",
            control_id=res.control_id,
            mode="remediate" if self.apply else "audit",
            risk_category="firewall_or_ssh" if res.high_risk else ("config_write" if self.apply else "read_only"),
            extra={"title": res.title, "detail": res.detail},
        )

    # --- Individual check/apply primitives ---

    def check_modprobe_disabled(self, control_id: str, title: str, module: str, conf_path: str, apply: bool) -> ControlResult:
        path = Path(conf_path)
        expected = f"install {module} /bin/false\nblacklist {module}\n"
        current = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
        has_install = bool(re.search(rf"^\s*install\s+{re.escape(module)}\s+/bin/(?:false|true)\s*$", current, re.M))
        has_blacklist = bool(re.search(rf"^\s*blacklist\s+{re.escape(module)}\s*$", current, re.M))
        loaded = _run_cmd(["lsmod"])
        is_loaded = bool(re.search(rf"^{re.escape(module.replace('-', '_'))}\s", loaded.stdout, re.M))

        if has_install and has_blacklist and not is_loaded:
            return ControlResult(control_id, title, "PASS", f"{conf_path} configured; module not loaded")
        if not apply:
            reasons = []
            if not has_install:
                reasons.append("missing install directive")
            if not has_blacklist:
                reasons.append("missing blacklist directive")
            if is_loaded:
                reasons.append("module currently loaded")
            return ControlResult(control_id, title, "FAIL", ", ".join(reasons))
        if not _is_root():
            return self._require_root(control_id, title, f"Would write {conf_path}")
        self._ensure_backup(control_id, path)
        _atomic_write_text(path, expected, mode=0o644)
        if is_loaded:
            _run_cmd(["modprobe", "-r", module])
        return ControlResult(control_id, title, "CHANGED", f"Wrote {conf_path}")

    def check_sysctl(
        self,
        control_id: str,
        title: str,
        key: str,
        expected: str,
        conf_path: str | None,
        apply: bool,
        *,
        ufw_override_key: str | None = None,
    ) -> ControlResult:
        live = _sysctl_live(key)
        path = Path(conf_path) if conf_path else None
        persisted = _parse_kv_file(path).get(key) if path else expected

        ufw_path = Path("/etc/ufw/sysctl.conf")
        ufw_conflict = False
        if ufw_override_key and ufw_path.exists():
            ufw_vals = _parse_kv_file(ufw_path)
            if ufw_vals.get(ufw_override_key) is not None and ufw_vals.get(ufw_override_key) != expected:
                ufw_conflict = True

        if live == expected and (path is None or persisted == expected) and not ufw_conflict:
            return ControlResult(control_id, title, "PASS", f"{key}={live}")

        details = []
        if live != expected:
            details.append(f"live={live!r} expected={expected!r}")
        if path is not None and persisted != expected:
            details.append(f"{path}={persisted!r}")
        if ufw_conflict:
            details.append(f"/etc/ufw/sysctl.conf overrides {ufw_override_key} to {_parse_kv_file(ufw_path).get(ufw_override_key)!r}")
        detail_str = "; ".join(details)

        if not apply or path is None:
            return ControlResult(control_id, title, "FAIL", detail_str, high_risk=ufw_conflict)
        if not _is_root():
            return self._require_root(control_id, title, detail_str)
        if ufw_conflict and not self._approve_firewall(
            f"Update /etc/ufw/sysctl.conf ({ufw_override_key}={expected}) so UFW does not override {key}?"
        ):
            return ControlResult(control_id, title, "SKIPPED", "Firewall config change not confirmed", high_risk=True)

        if persisted != expected:
            self._ensure_backup(control_id, path)
            existing = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
            _atomic_write_text(path, _upsert_kv_content(existing, key, expected, sep=" = "), mode=0o644)
        if ufw_conflict:
            self._ensure_backup(control_id, ufw_path)
            existing_ufw = ufw_path.read_text(encoding="utf-8", errors="replace")
            _atomic_write_text(
                ufw_path,
                _upsert_kv_content(existing_ufw, ufw_override_key, expected, sep="="),
                mode=0o644,
            )
        wres = _run_cmd(["sysctl", "-w", f"{key}={expected}"])
        if wres.returncode != 0:
            return ControlResult(control_id, title, "FAIL", f"sysctl -w failed: {wres.stderr.strip()}")
        return ControlResult(control_id, title, "CHANGED", f"Set {key}={expected} ({detail_str})", high_risk=ufw_conflict)

    def check_packages_and_service(
        self,
        control_id: str,
        title: str,
        packages: list[str],
        service: str | None,
        apply: bool,
    ) -> ControlResult:
        missing = [p for p in packages if not _pkg_installed(p)]
        en, ac = _service_state(service) if service else ("enabled", "active")
        svc_ok = (service is None) or (en in ("enabled", "static", "alias") and ac == "active")
        if not missing and svc_ok:
            extra = f"; {service} {en}/{ac}" if service else ""
            return ControlResult(control_id, title, "PASS", f"installed: {', '.join(packages)}{extra}")
        detail = []
        if missing:
            detail.append(f"missing packages: {', '.join(missing)}")
        if service and not svc_ok:
            detail.append(f"{service} is {en}/{ac}")
        if not apply:
            return ControlResult(control_id, title, "FAIL", "; ".join(detail))
        if not _is_root():
            return self._require_root(control_id, title, "; ".join(detail))
        if missing:
            env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
            proc = subprocess.run(
                ["apt-get", "install", "-y", *missing],
                capture_output=True,
                text=True,
                env=env,
                timeout=180,
                check=False,
            )
            if proc.returncode != 0:
                return ControlResult(control_id, title, "FAIL", f"apt-get install failed: {proc.stderr.strip()[:200]}")
        if service and not svc_ok:
            proc = _run_cmd(["systemctl", "enable", "--now", service])
            if proc.returncode != 0:
                return ControlResult(control_id, title, "FAIL", f"systemctl enable --now {service} failed: {proc.stderr.strip()}")
        return ControlResult(control_id, title, "CHANGED", f"Fixed: {'; '.join(detail)}")

    def check_units_disabled(self, control_id: str, title: str, units: list[str], apply: bool) -> ControlResult:
        bad: list[str] = []
        bad_units: list[str] = []
        for u in units:
            en, ac = _service_state(u)
            if en == "not-found" and ac == "inactive":
                continue
            if en in ("enabled", "enabled-runtime") or ac == "active":
                bad.append(f"{u}={en}/{ac}")
                bad_units.append(u)
        if not bad:
            return ControlResult(control_id, title, "PASS", f"disabled/inactive: {', '.join(units)}")
        if not apply:
            return ControlResult(control_id, title, "FAIL", "; ".join(bad))
        if not _is_root():
            return self._require_root(control_id, title, "; ".join(bad))
        proc = _run_cmd(["systemctl", "disable", "--now", *bad_units])
        if proc.returncode != 0:
            return ControlResult(control_id, title, "FAIL", f"systemctl disable failed: {proc.stderr.strip()[:200]}")
        return ControlResult(control_id, title, "CHANGED", f"Disabled/stopped: {', '.join(bad_units)}")

    def check_apport_disabled(self, apply: bool) -> ControlResult:
        cid, title = "1.5.7", "Ensure Automatic Error Reporting (apport) is disabled"
        if not _pkg_installed("apport"):
            return ControlResult(cid, title, "PASS", "apport not installed")
        cfg = Path("/etc/default/apport")
        enabled_val = _parse_kv_file(cfg).get("enabled")
        en, ac = _service_state("apport.service")
        if enabled_val == "0" and en not in ("enabled", "enabled-runtime") and ac != "active":
            return ControlResult(cid, title, "PASS", "enabled=0; apport.service disabled/inactive")
        detail = f"/etc/default/apport enabled={enabled_val!r}; apport.service {en}/{ac}"
        if not apply:
            return ControlResult(cid, title, "FAIL", detail)
        if not _is_root():
            return self._require_root(cid, title, detail)
        self._ensure_backup(cid, cfg)
        existing = cfg.read_text(encoding="utf-8", errors="replace") if cfg.exists() else ""
        _atomic_write_text(cfg, _upsert_kv_content(existing, "enabled", "0", sep="="), mode=0o644)
        _run_cmd(["systemctl", "disable", "--now", "apport.service"])
        # Ensure live fs.suid_dumpable drops back to 0 immediately
        _run_cmd(["sysctl", "-w", "fs.suid_dumpable=0"])
        return ControlResult(cid, title, "CHANGED", "Disabled apport and reset fs.suid_dumpable=0")

    def check_exact_file(
        self,
        control_id: str,
        title: str,
        path_str: str,
        expected: str,
        apply: bool,
        *,
        mode: int = 0o644,
        post_cmd: list[str] | None = None,
    ) -> ControlResult:
        path = Path(path_str)
        current = path.read_text(encoding="utf-8", errors="replace") if path.exists() else None
        if current == expected:
            return ControlResult(control_id, title, "PASS", f"{path_str} matches expected")
        detail = f"{path_str} missing" if current is None else f"{path_str} differs from expected"
        if not apply:
            return ControlResult(control_id, title, "FAIL", detail)
        if not _is_root():
            return self._require_root(control_id, title, detail)
        self._ensure_backup(control_id, path)
        _atomic_write_text(path, expected, mode=mode)
        if post_cmd:
            proc = _run_cmd(post_cmd)
            if proc.returncode != 0:
                return ControlResult(control_id, title, "FAIL", f"Post command {' '.join(post_cmd)} failed: {proc.stderr.strip()}")
        return ControlResult(control_id, title, "CHANGED", f"Updated {path_str}")

    def check_line_present(
        self,
        control_id: str,
        title: str,
        path_str: str,
        line: str,
        apply: bool,
    ) -> ControlResult:
        path = Path(path_str)
        lines = [ln.strip() for ln in path.read_text(encoding="utf-8", errors="replace").splitlines()] if path.exists() else []
        if line in lines:
            return ControlResult(control_id, title, "PASS", f"{line!r} present in {path_str}")
        if not apply:
            return ControlResult(control_id, title, "FAIL", f"{line!r} missing from {path_str}")
        if not _is_root():
            return self._require_root(control_id, title, f"Would add {line!r} to {path_str}")
        self._ensure_backup(control_id, path)
        existing = path.read_text(encoding="utf-8", errors="replace").strip() if path.exists() else ""
        new_text = f"{existing}\n{line}\n" if existing else f"{line}\n"
        _atomic_write_text(path, new_text, mode=0o644)
        return ControlResult(control_id, title, "CHANGED", f"Added {line!r} to {path_str}")

    def check_perms(
        self,
        control_id: str,
        title: str,
        path_str: str,
        expected_mode: int,
        expected_user: str,
        expected_group: str,
        apply: bool,
        *,
        strict: bool = False,
    ) -> ControlResult:
        path = Path(path_str)
        info = _stat_info(path)
        if info is None:
            return ControlResult(control_id, title, "SKIPPED", f"{path_str} does not exist")
        mode, user, group = info
        mode_ok = (mode == expected_mode) if strict else (mode & ~expected_mode == 0)
        if mode_ok and user == expected_user and group == expected_group:
            return ControlResult(control_id, title, "PASS", f"{oct(mode)[2:]} {user}:{group}")
        detail = f"{oct(mode)[2:]} {user}:{group} (expected {oct(expected_mode)[2:]} {expected_user}:{expected_group})"
        if not apply:
            return ControlResult(control_id, title, "FAIL", detail)
        if not _is_root():
            return self._require_root(control_id, title, detail)
        uid = pwd.getpwnam(expected_user).pw_uid
        gid = grp.getgrnam(expected_group).gr_gid
        os.chmod(path, expected_mode)
        os.chown(path, uid, gid)
        return ControlResult(control_id, title, "CHANGED", f"Set {oct(expected_mode)[2:]} {expected_user}:{expected_group}")

    def check_ufw_enabled(self, apply: bool) -> ControlResult:
        cid, title = "4.1.1", "Ensure ufw is installed and enabled"
        if not _pkg_installed("ufw"):
            if not apply:
                return ControlResult(cid, title, "FAIL", "ufw package not installed", high_risk=True)
            return self._require_root(cid, title, "ufw not installed")
        conf = _parse_kv_file(Path("/etc/ufw/ufw.conf"))
        enabled_cfg = conf.get("ENABLED", "").lower() == "yes"
        if not _is_root():
            if enabled_cfg:
                return ControlResult(cid, title, "PASS", "ENABLED=yes in /etc/ufw/ufw.conf (run with sudo for live status)")
            return ControlResult(cid, title, "FAIL", "ENABLED!=yes in /etc/ufw/ufw.conf", high_risk=True)
        status = _run_cmd(["ufw", "status"])
        active = status.returncode == 0 and "status: active" in status.stdout.lower()
        if enabled_cfg and active:
            return ControlResult(cid, title, "PASS", "ufw enabled and active")
        if not apply:
            return ControlResult(cid, title, "FAIL", f"ufw.conf ENABLED={conf.get('ENABLED')!r}, active={active}", high_risk=True)
        if not self._approve_firewall("Enable UFW firewall (ufw --force enable)?"):
            return ControlResult(cid, title, "SKIPPED", "Firewall change not confirmed", high_risk=True)
        self._ensure_backup(cid, Path("/etc/ufw/ufw.conf"))
        proc = _run_cmd(["ufw", "--force", "enable"])
        if proc.returncode != 0:
            return ControlResult(cid, title, "FAIL", f"ufw enable failed: {proc.stderr.strip()}", high_risk=True)
        return ControlResult(cid, title, "CHANGED", "Enabled UFW", high_risk=True)

    def check_ufw_routed_deny(self, apply: bool) -> ControlResult:
        cid, title = "4.1.5", "Ensure ufw default routed policy is deny"
        if not _is_root():
            return ControlResult(cid, title, "SKIPPED", "Requires sudo to inspect ufw status verbose", high_risk=True)
        res = _run_cmd(["ufw", "status", "verbose"])
        if res.returncode != 0:
            return ControlResult(cid, title, "FAIL", f"ufw status verbose failed: {res.stderr.strip()}", high_risk=True)
        if re.search(r"Default:.*deny \(routed\)", res.stdout, re.I):
            return ControlResult(cid, title, "PASS", "default routed policy is deny")
        if not apply:
            default_line = next((ln.strip() for ln in res.stdout.splitlines() if ln.startswith("Default:")), "unknown")
            return ControlResult(cid, title, "FAIL", default_line, high_risk=True)
        if not self._approve_firewall("Set UFW default routed policy to deny (ufw default deny routed)?"):
            return ControlResult(cid, title, "SKIPPED", "Firewall change not confirmed", high_risk=True)
        self._ensure_backup(cid, Path("/etc/default/ufw"))
        proc = _run_cmd(["ufw", "default", "deny", "routed"])
        if proc.returncode != 0:
            return ControlResult(cid, title, "FAIL", f"ufw default deny routed failed: {proc.stderr.strip()}", high_risk=True)
        return ControlResult(cid, title, "CHANGED", "Set default routed policy to deny", high_risk=True)

    def check_state_dir_perms(self, apply: bool) -> ControlResult:
        cid, title = "local.state", "Ensure /var/lib/cis-agent directories are mode 0700"
        base = Path(self.rt.settings.safety.state_dir)
        if not base.exists():
            return ControlResult(cid, title, "SKIPPED", f"{base} does not exist yet")
        targets = [base] + [base / sub for sub in ("backups", "logs", "reports") if (base / sub).exists()]
        bad = [f"{p}={oct(stat.S_IMODE(p.stat().st_mode))[2:]}" for p in targets if stat.S_IMODE(p.stat().st_mode) != 0o700]
        if not bad:
            return ControlResult(cid, title, "PASS", "all existing dirs are 0700")
        if not apply:
            return ControlResult(cid, title, "FAIL", f"world/group accessible: {', '.join(bad)}")
        if not _is_root():
            return self._require_root(cid, title, ", ".join(bad))
        for p in targets:
            os.chmod(p, 0o700)
        return ControlResult(cid, title, "CHANGED", f"Set 0700 on {len(targets)} director(y/ies)")

    def build_controls(self) -> list[ControlSpec]:
        specs: list[ControlSpec] = [
            # Stage 1: Firewall, AppArmor & legacy filesystems
            ControlSpec("4.1.1", "Ensure ufw is installed and enabled", lambda r, a: r.check_ufw_enabled(a), high_risk=True),
            ControlSpec("4.1.5", "Ensure ufw default routed policy is deny", lambda r, a: r.check_ufw_routed_deny(a), high_risk=True),
            ControlSpec("1.3.1.1", "Ensure AppArmor packages are installed and active", lambda r, a: r.check_packages_and_service("1.3.1.1", "Ensure AppArmor packages are installed and active", ["apparmor", "apparmor-utils"], "apparmor", a)),
            ControlSpec("1.1.1.1", "Ensure cramfs kernel module is not available", lambda r, a: r.check_modprobe_disabled("1.1.1.1", "Ensure cramfs kernel module is not available", "cramfs", "/etc/modprobe.d/60-cramfs.conf", a)),
            ControlSpec("1.1.1.2", "Ensure freevxfs kernel module is not available", lambda r, a: r.check_modprobe_disabled("1.1.1.2", "Ensure freevxfs kernel module is not available", "freevxfs", "/etc/modprobe.d/60-freevxfs.conf", a)),
            ControlSpec("1.1.1.3", "Ensure hfs kernel module is not available", lambda r, a: r.check_modprobe_disabled("1.1.1.3", "Ensure hfs kernel module is not available", "hfs", "/etc/modprobe.d/60-hfs.conf", a)),
            ControlSpec("1.1.1.4", "Ensure hfsplus kernel module is not available", lambda r, a: r.check_modprobe_disabled("1.1.1.4", "Ensure hfsplus kernel module is not available", "hfsplus", "/etc/modprobe.d/60-hfsplus.conf", a)),
            ControlSpec("1.1.1.5", "Ensure jffs2 kernel module is not available", lambda r, a: r.check_modprobe_disabled("1.1.1.5", "Ensure jffs2 kernel module is not available", "jffs2", "/etc/modprobe.d/60-jffs2.conf", a)),
            ControlSpec("1.1.1.9", "Ensure firewire-core kernel module is not available", lambda r, a: r.check_modprobe_disabled("1.1.1.9", "Ensure firewire-core kernel module is not available", "firewire-core", "/etc/modprobe.d/60-firewire-core.conf", a)),
            # Stage 2: Kernel pointers, apport, auditd & IPv6 accept_ra
            ControlSpec("1.5.7", "Ensure Automatic Error Reporting (apport) is disabled", lambda r, a: r.check_apport_disabled(a)),
            ControlSpec("1.5.8", "Ensure kernel.kptr_restrict = 2", lambda r, a: r.check_sysctl("1.5.8", "Ensure kernel.kptr_restrict = 2", "kernel.kptr_restrict", "2", "/etc/sysctl.d/60-kernel_sysctl.conf", a)),
            ControlSpec("6.2.1.1", "Ensure auditd is installed and active", lambda r, a: r.check_packages_and_service("6.2.1.1", "Ensure auditd is installed and active", ["auditd", "audispd-plugins"], "auditd", a)),
            ControlSpec("3.3.2.7", "Ensure net.ipv6.conf.all.accept_ra = 0", lambda r, a: r.check_sysctl("3.3.2.7", "Ensure net.ipv6.conf.all.accept_ra = 0", "net.ipv6.conf.all.accept_ra", "0", "/etc/sysctl.d/60-ipv6_sysctl.conf", a)),
            ControlSpec("3.3.2.8", "Ensure net.ipv6.conf.default.accept_ra = 0", lambda r, a: r.check_sysctl("3.3.2.8", "Ensure net.ipv6.conf.default.accept_ra = 0", "net.ipv6.conf.default.accept_ra", "0", "/etc/sysctl.d/60-ipv6_sysctl.conf", a)),
            # Stage 3 & 4: Core dumps, IPv4/IPv6 sysctls, APT, core limits, cron perms
            ControlSpec("1.5.4", "Ensure fs.suid_dumpable = 0", lambda r, a: r.check_sysctl("1.5.4", "Ensure fs.suid_dumpable = 0", "fs.suid_dumpable", "0", "/etc/sysctl.d/60-fs_sysctl.conf", a)),
            ControlSpec("3.3.1.4", "Ensure net.ipv4.conf.all.send_redirects = 0", lambda r, a: r.check_sysctl("3.3.1.4", "Ensure net.ipv4.conf.all.send_redirects = 0", "net.ipv4.conf.all.send_redirects", "0", "/etc/sysctl.d/60-ipv4_sysctl.conf", a)),
            ControlSpec("3.3.1.5", "Ensure net.ipv4.conf.default.send_redirects = 0", lambda r, a: r.check_sysctl("3.3.1.5", "Ensure net.ipv4.conf.default.send_redirects = 0", "net.ipv4.conf.default.send_redirects", "0", "/etc/sysctl.d/60-ipv4_sysctl.conf", a)),
            ControlSpec("3.3.1.8", "Ensure net.ipv4.conf.all.accept_redirects = 0", lambda r, a: r.check_sysctl("3.3.1.8", "Ensure net.ipv4.conf.all.accept_redirects = 0", "net.ipv4.conf.all.accept_redirects", "0", "/etc/sysctl.d/60-ipv4_sysctl.conf", a)),
            ControlSpec("3.3.1.9", "Ensure net.ipv4.conf.default.accept_redirects = 0", lambda r, a: r.check_sysctl("3.3.1.9", "Ensure net.ipv4.conf.default.accept_redirects = 0", "net.ipv4.conf.default.accept_redirects", "0", "/etc/sysctl.d/60-ipv4_sysctl.conf", a)),
            ControlSpec("3.3.1.10", "Ensure net.ipv4.conf.all.secure_redirects = 0", lambda r, a: r.check_sysctl("3.3.1.10", "Ensure net.ipv4.conf.all.secure_redirects = 0", "net.ipv4.conf.all.secure_redirects", "0", "/etc/sysctl.d/60-ipv4_sysctl.conf", a)),
            ControlSpec("3.3.1.11", "Ensure net.ipv4.conf.default.secure_redirects = 0", lambda r, a: r.check_sysctl("3.3.1.11", "Ensure net.ipv4.conf.default.secure_redirects = 0", "net.ipv4.conf.default.secure_redirects", "0", "/etc/sysctl.d/60-ipv4_sysctl.conf", a)),
            ControlSpec("3.3.1.12", "Ensure net.ipv4.conf.all.rp_filter = 1", lambda r, a: r.check_sysctl("3.3.1.12", "Ensure net.ipv4.conf.all.rp_filter = 1", "net.ipv4.conf.all.rp_filter", "1", "/etc/sysctl.d/60-ipv4_sysctl.conf", a)),
            ControlSpec("3.3.1.13", "Ensure net.ipv4.conf.default.rp_filter = 1", lambda r, a: r.check_sysctl("3.3.1.13", "Ensure net.ipv4.conf.default.rp_filter = 1", "net.ipv4.conf.default.rp_filter", "1", "/etc/sysctl.d/60-ipv4_sysctl.conf", a)),
            ControlSpec("3.3.1.16", "Ensure net.ipv4.conf.all.log_martians = 1", lambda r, a: r.check_sysctl("3.3.1.16", "Ensure net.ipv4.conf.all.log_martians = 1", "net.ipv4.conf.all.log_martians", "1", "/etc/sysctl.d/60-ipv4_sysctl.conf", a, ufw_override_key="net/ipv4/conf/all/log_martians"), high_risk=True),
            ControlSpec("3.3.1.17", "Ensure net.ipv4.conf.default.log_martians = 1", lambda r, a: r.check_sysctl("3.3.1.17", "Ensure net.ipv4.conf.default.log_martians = 1", "net.ipv4.conf.default.log_martians", "1", "/etc/sysctl.d/60-ipv4_sysctl.conf", a, ufw_override_key="net/ipv4/conf/default/log_martians"), high_risk=True),
            ControlSpec("3.3.2.3", "Ensure net.ipv6.conf.all.accept_redirects = 0", lambda r, a: r.check_sysctl("3.3.2.3", "Ensure net.ipv6.conf.all.accept_redirects = 0", "net.ipv6.conf.all.accept_redirects", "0", "/etc/sysctl.d/60-ipv6_sysctl.conf", a)),
            ControlSpec("3.3.2.4", "Ensure net.ipv6.conf.default.accept_redirects = 0", lambda r, a: r.check_sysctl("3.3.2.4", "Ensure net.ipv6.conf.default.accept_redirects = 0", "net.ipv6.conf.default.accept_redirects", "0", "/etc/sysctl.d/60-ipv6_sysctl.conf", a)),
            ControlSpec("1.2.1.15", "Ensure Acquire::Check-Date is configured", lambda r, a: r.check_line_present("1.2.1.15", "Ensure Acquire::Check-Date is configured", "/etc/apt/apt.conf.d/99-no-insecure-repositories", 'Acquire::Check-Date "true";', a)),
            ControlSpec("1.5.10", "Ensure core file size is configured (* hard core 0)", lambda r, a: r.check_line_present("1.5.10", "Ensure core file size is configured (* hard core 0)", "/etc/security/limits.d/60-limits.conf", "* hard core 0", a)),
            ControlSpec("2.4.1.2", "Ensure permissions on /etc/crontab are 600 root:root", lambda r, a: r.check_perms("2.4.1.2", "Ensure permissions on /etc/crontab are 600 root:root", "/etc/crontab", 0o600, "root", "root", a)),
            ControlSpec("2.4.1.3", "Ensure permissions on /etc/cron.hourly are 700 root:root", lambda r, a: r.check_perms("2.4.1.3", "Ensure permissions on /etc/cron.hourly are 700 root:root", "/etc/cron.hourly", 0o700, "root", "root", a)),
            ControlSpec("2.4.1.4", "Ensure permissions on /etc/cron.daily are 700 root:root", lambda r, a: r.check_perms("2.4.1.4", "Ensure permissions on /etc/cron.daily are 700 root:root", "/etc/cron.daily", 0o700, "root", "root", a)),
            ControlSpec("2.4.1.5", "Ensure permissions on /etc/cron.weekly are 700 root:root", lambda r, a: r.check_perms("2.4.1.5", "Ensure permissions on /etc/cron.weekly are 700 root:root", "/etc/cron.weekly", 0o700, "root", "root", a)),
            ControlSpec("2.4.1.6", "Ensure permissions on /etc/cron.monthly are 700 root:root", lambda r, a: r.check_perms("2.4.1.6", "Ensure permissions on /etc/cron.monthly are 700 root:root", "/etc/cron.monthly", 0o700, "root", "root", a)),
            ControlSpec("2.4.1.7", "Ensure permissions on /etc/cron.yearly are 700 root:root", lambda r, a: r.check_perms("2.4.1.7", "Ensure permissions on /etc/cron.yearly are 700 root:root", "/etc/cron.yearly", 0o700, "root", "root", a)),
            ControlSpec("2.4.1.8", "Ensure permissions on /etc/cron.d are 700 root:root", lambda r, a: r.check_perms("2.4.1.8", "Ensure permissions on /etc/cron.d are 700 root:root", "/etc/cron.d", 0o700, "root", "root", a)),
            # Stage 5: journald, banners, avahi, cups (+ cups-browsed)
            ControlSpec("6.1.1.1.6", "Ensure journald persistent/compressed config (60-cis.conf)", lambda r, a: r.check_exact_file("6.1.1.1.6", "Ensure journald persistent/compressed config (60-cis.conf)", "/etc/systemd/journald.conf.d/60-cis.conf", JOURNALD_CONF_TEXT, a, mode=0o644, post_cmd=["systemctl", "restart", "systemd-journald"])),
            ControlSpec("1.6.2", "Ensure /etc/issue warning banner is configured", lambda r, a: r.check_exact_file("1.6.2", "Ensure /etc/issue warning banner is configured", "/etc/issue", BANNER_TEXT, a, mode=0o644)),
            ControlSpec("1.6.3", "Ensure /etc/issue.net warning banner is configured", lambda r, a: r.check_exact_file("1.6.3", "Ensure /etc/issue.net warning banner is configured", "/etc/issue.net", BANNER_TEXT, a, mode=0o644)),
            ControlSpec("2.1.2", "Ensure avahi-daemon is disabled and inactive", lambda r, a: r.check_units_disabled("2.1.2", "Ensure avahi-daemon is disabled and inactive", ["avahi-daemon.socket", "avahi-daemon.service"], a)),
            ControlSpec("2.1.4.cups", "Ensure cups and cups-browsed are disabled and inactive", lambda r, a: r.check_units_disabled("2.1.4.cups", "Ensure cups and cups-browsed are disabled and inactive", ["cups-browsed.service", "cups.socket", "cups.path", "cups.service"], a)),
            # State directory hygiene
            ControlSpec("local.state", "Ensure /var/lib/cis-agent directories are mode 0700", lambda r, a: r.check_state_dir_perms(a)),
            # Already-compliant read-only checks from checklist
            ControlSpec("1.5.1", "Ensure fs.protected_hardlinks = 1", lambda r, _a: r.check_sysctl("1.5.1", "Ensure fs.protected_hardlinks = 1", "fs.protected_hardlinks", "1", None, False)),
            ControlSpec("1.5.2", "Ensure fs.protected_symlinks = 1", lambda r, _a: r.check_sysctl("1.5.2", "Ensure fs.protected_symlinks = 1", "fs.protected_symlinks", "1", None, False)),
            ControlSpec("1.5.3", "Ensure kernel.yama.ptrace_scope = 1", lambda r, _a: r.check_sysctl("1.5.3", "Ensure kernel.yama.ptrace_scope = 1", "kernel.yama.ptrace_scope", "1", None, False)),
            ControlSpec("1.5.5", "Ensure kernel.dmesg_restrict = 1", lambda r, _a: r.check_sysctl("1.5.5", "Ensure kernel.dmesg_restrict = 1", "kernel.dmesg_restrict", "1", None, False)),
            ControlSpec("1.5.9", "Ensure kernel.randomize_va_space = 2", lambda r, _a: r.check_sysctl("1.5.9", "Ensure kernel.randomize_va_space = 2", "kernel.randomize_va_space", "2", None, False)),
            ControlSpec("3.3.1.1", "Ensure net.ipv4.ip_forward = 0", lambda r, _a: r.check_sysctl("3.3.1.1", "Ensure net.ipv4.ip_forward = 0", "net.ipv4.ip_forward", "0", None, False)),
            ControlSpec("3.3.1.6", "Ensure net.ipv4.icmp_ignore_bogus_error_responses = 1", lambda r, _a: r.check_sysctl("3.3.1.6", "Ensure net.ipv4.icmp_ignore_bogus_error_responses = 1", "net.ipv4.icmp_ignore_bogus_error_responses", "1", None, False)),
            ControlSpec("3.3.1.7", "Ensure net.ipv4.icmp_echo_ignore_broadcasts = 1", lambda r, _a: r.check_sysctl("3.3.1.7", "Ensure net.ipv4.icmp_echo_ignore_broadcasts = 1", "net.ipv4.icmp_echo_ignore_broadcasts", "1", None, False)),
            ControlSpec("3.3.1.14", "Ensure net.ipv4.conf.all.accept_source_route = 0", lambda r, _a: r.check_sysctl("3.3.1.14", "Ensure net.ipv4.conf.all.accept_source_route = 0", "net.ipv4.conf.all.accept_source_route", "0", None, False)),
            ControlSpec("3.3.1.15", "Ensure net.ipv4.conf.default.accept_source_route = 0", lambda r, _a: r.check_sysctl("3.3.1.15", "Ensure net.ipv4.conf.default.accept_source_route = 0", "net.ipv4.conf.default.accept_source_route", "0", None, False)),
            ControlSpec("3.3.1.18", "Ensure net.ipv4.tcp_syncookies = 1", lambda r, _a: r.check_sysctl("3.3.1.18", "Ensure net.ipv4.tcp_syncookies = 1", "net.ipv4.tcp_syncookies", "1", None, False)),
            ControlSpec("3.3.2.1", "Ensure net.ipv6.conf.all.forwarding = 0", lambda r, _a: r.check_sysctl("3.3.2.1", "Ensure net.ipv6.conf.all.forwarding = 0", "net.ipv6.conf.all.forwarding", "0", None, False)),
            ControlSpec("3.3.2.5", "Ensure net.ipv6.conf.all.accept_source_route = 0", lambda r, _a: r.check_sysctl("3.3.2.5", "Ensure net.ipv6.conf.all.accept_source_route = 0", "net.ipv6.conf.all.accept_source_route", "0", None, False)),
            ControlSpec("3.3.2.6", "Ensure net.ipv6.conf.default.accept_source_route = 0", lambda r, _a: r.check_sysctl("3.3.2.6", "Ensure net.ipv6.conf.default.accept_source_route = 0", "net.ipv6.conf.default.accept_source_route", "0", None, False)),
            ControlSpec("7.1.1", "Ensure /etc/passwd perms 644 root:root", lambda r, _a: r.check_perms("7.1.1", "Ensure /etc/passwd perms 644 root:root", "/etc/passwd", 0o644, "root", "root", False)),
            ControlSpec("7.1.2", "Ensure /etc/passwd- perms 644 root:root", lambda r, _a: r.check_perms("7.1.2", "Ensure /etc/passwd- perms 644 root:root", "/etc/passwd-", 0o644, "root", "root", False)),
            ControlSpec("7.1.3", "Ensure /etc/group perms 644 root:root", lambda r, _a: r.check_perms("7.1.3", "Ensure /etc/group perms 644 root:root", "/etc/group", 0o644, "root", "root", False)),
            ControlSpec("7.1.4", "Ensure /etc/group- perms 644 root:root", lambda r, _a: r.check_perms("7.1.4", "Ensure /etc/group- perms 644 root:root", "/etc/group-", 0o644, "root", "root", False)),
            ControlSpec("7.1.5", "Ensure /etc/shadow perms 640 root:shadow", lambda r, _a: r.check_perms("7.1.5", "Ensure /etc/shadow perms 640 root:shadow", "/etc/shadow", 0o640, "root", "shadow", False)),
            ControlSpec("7.1.6", "Ensure /etc/shadow- perms 640 root:shadow", lambda r, _a: r.check_perms("7.1.6", "Ensure /etc/shadow- perms 640 root:shadow", "/etc/shadow-", 0o640, "root", "shadow", False)),
            ControlSpec("7.1.7", "Ensure /etc/gshadow perms 640 root:shadow", lambda r, _a: r.check_perms("7.1.7", "Ensure /etc/gshadow perms 640 root:shadow", "/etc/gshadow", 0o640, "root", "shadow", False)),
            ControlSpec("7.1.8", "Ensure /etc/gshadow- perms 640 root:shadow", lambda r, _a: r.check_perms("7.1.8", "Ensure /etc/gshadow- perms 640 root:shadow", "/etc/gshadow-", 0o640, "root", "shadow", False)),
            ControlSpec("pkg.base", "Ensure unattended-upgrades, rsyslog, and chrony installed/active", lambda r, _a: r.check_packages_and_service("pkg.base", "Ensure unattended-upgrades, rsyslog, and chrony installed/active", ["unattended-upgrades", "rsyslog", "chrony"], "chrony", False)),
            ControlSpec("5.1.pkg", "Ensure openssh-server is not installed (local terminal)", lambda _r, _a: ControlResult("5.1.pkg", "Ensure openssh-server is not installed (local terminal)", "PASS" if not _pkg_installed("openssh-server") else "FAIL", "not installed" if not _pkg_installed("openssh-server") else "installed")),
            # Intentionally skipped controls (documented in hardening_checklist.md)
            ControlSpec("1.1.1.7", "squashfs kernel module (used by Ubuntu snaps)", lambda _r, _a: ControlResult("1.1.1.7", "squashfs kernel module (used by Ubuntu snaps)", "SKIPPED", "Intentionally skipped for snap desktop safety")),
            ControlSpec("1.1.1.10", "usb_storage kernel module (used by USB devices)", lambda _r, _a: ControlResult("1.1.1.10", "usb_storage kernel module (used by USB devices)", "SKIPPED", "Intentionally skipped for USB device safety")),
            ControlSpec("5.1", "SSH server hardening", lambda _r, _a: ControlResult("5.1", "SSH server hardening", "SKIPPED", "openssh-server not installed / local terminal only")),
            ControlSpec("5.3.3.x", "PAM password quality & PASS_MAX_DAYS", lambda _r, _a: ControlResult("5.3.3.x", "PAM password quality & PASS_MAX_DAYS", "SKIPPED", "Intentionally skipped to avoid local workstation lockout")),
        ]
        return specs

    def run(self) -> list[ControlResult]:
        if os.name != "posix" or shutil.which("sysctl") is None:
            return [ControlResult("os", "Ubuntu host check", "SKIPPED", "Non-Linux host")]
        results: list[ControlResult] = []
        for spec in self.build_controls():
            try:
                res = spec.handler(self, self.apply)
            except Exception as exc:
                res = ControlResult(spec.control_id, spec.title, "FAIL", f"Exception: {exc}", high_risk=spec.high_risk)
            self._log(res)
            results.append(res)
        return results


def summarize_results(results: list[ControlResult]) -> dict[str, int]:
    counts = {"PASS": 0, "FAIL": 0, "CHANGED": 0, "SKIPPED": 0}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    return counts


def _default_confirm(prompt: str) -> bool:
    if not sys.stdin.isatty():
        return False
    ans = input(f"[CONFIRM FIREWALL CHANGE] {prompt} [y/N]: ").strip().lower()
    return ans in ("y", "yes")


def run_baseline_cli(
    *,
    apply: bool = False,
    confirm_firewall: bool = False,
    settings: Settings | None = None,
) -> int:
    cfg = settings or load_settings()
    rt = AgentRuntime.create(cfg)
    mode_label = "APPLY" if apply else "CHECK (read-only)"
    print(f"=== CIS Ubuntu 26.04 L1 Workstation Baseline [{mode_label}] ===")
    print(f"Session: {rt.session_id} | State dir: {cfg.get_state_dir()}")
    if apply and not _is_root():
        print("Note: Not running as root — privileged remediations will report FAIL and require sudo.\n")

    runner = BaselineRunner(
        rt,
        apply=apply,
        confirm_firewall=confirm_firewall,
        interactive_confirm=_default_confirm,
    )
    results = runner.run()
    for r in results:
        detail = f" — {r.detail}" if r.detail else ""
        print(f"[{r.status:<7}] {r.control_id:<10} {r.title}{detail}")

    counts = summarize_results(results)
    print(
        f"\nSummary: PASS={counts['PASS']} CHANGED={counts['CHANGED']} "
        f"SKIPPED={counts['SKIPPED']} FAIL={counts['FAIL']} (total={len(results)})"
    )
    if counts["CHANGED"] > 0:
        print(f"Backups saved under: {rt.backup_manager.backup_root / rt.session_id}")
    return 1 if counts["FAIL"] > 0 else 0
