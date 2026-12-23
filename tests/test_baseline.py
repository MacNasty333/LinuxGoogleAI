"""Tests for the non-interactive L1 Workstation baseline runner and 0700 state dirs."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from cis_agent.baseline import (
    ControlResult,
    _parse_kv_file,
    _upsert_kv_content,
    summarize_results,
)
from cis_agent.safety.audit_log import AuditLogger
from cis_agent.safety.backup import BackupManager


def test_upsert_kv_content_is_idempotent_and_deduplicates() -> None:
    raw = "\n\nnet.ipv4.conf.all.log_martians = 0\n\nnet.ipv4.conf.all.log_martians = 0\n\n"
    once = _upsert_kv_content(raw, "net.ipv4.conf.all.log_martians", "1", sep=" = ")
    twice = _upsert_kv_content(once, "net.ipv4.conf.all.log_martians", "1", sep=" = ")
    assert once == "net.ipv4.conf.all.log_martians = 1\n"
    assert twice == once


def test_upsert_kv_content_preserves_comments_and_ufw_sep() -> None:
    raw = "# comment\nnet/ipv4/conf/all/log_martians=0\nnet/ipv4/conf/default/log_martians=0\n"
    out = _upsert_kv_content(raw, "net/ipv4/conf/all/log_martians", "1", sep="=")
    assert "# comment" in out
    assert "net/ipv4/conf/all/log_martians=1" in out
    assert "net/ipv4/conf/default/log_martians=0" in out


def test_parse_kv_file(tmp_path: Path) -> None:
    p = tmp_path / "test.conf"
    p.write_text("# header\nfoo = 1\nbar=2\n\n", encoding="utf-8")
    assert _parse_kv_file(p) == {"foo": "1", "bar": "2"}


def test_summarize_results() -> None:
    results = [
        ControlResult("1.1.1.1", "a", "PASS"),
        ControlResult("1.5.4", "b", "FAIL"),
        ControlResult("2.1.2", "c", "CHANGED"),
        ControlResult("1.1.1.7", "d", "SKIPPED"),
    ]
    assert summarize_results(results) == {"PASS": 1, "FAIL": 1, "CHANGED": 1, "SKIPPED": 1}


def test_backup_and_audit_dirs_are_0700(tmp_path: Path) -> None:
    if os.name != "posix":
        return
    bak_dir = tmp_path / "backups"
    log_dir = tmp_path / "logs"
    bm = BackupManager(bak_dir)
    al = AuditLogger(log_dir, "sess1")
    al.log("test")
    sdir = bm._session_dir("sess1")
    assert stat.S_IMODE(bak_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(log_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(sdir.stat().st_mode) == 0o700
