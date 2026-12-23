"""Unit tests for the standalone 8-phase file backup workflow example."""

from __future__ import annotations

import importlib.util
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parents[1] / "examples" / "file_backup_workflow.py"
_SPEC = importlib.util.spec_from_file_location("file_backup_workflow", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
import sys  # noqa: E402

sys.modules["file_backup_workflow"] = _MOD
_SPEC.loader.exec_module(_MOD)

build_cron_line = _MOD.build_cron_line
run_backup_workflow = _MOD.run_backup_workflow


def _make_sample_source(root: Path) -> Path:
    src = root / "source_data"
    src.mkdir(parents=True)
    (src / "01_System_and_Processes.txt").write_text("uname -a\nuptime\n", encoding="utf-8")
    (src / "02_Users_Passwords_and_Recovery.txt").write_text("w\nlast\n", encoding="utf-8")
    return src


def test_build_cron_line_escapes_percent() -> None:
    line_daily = build_cron_line(Path("/home/user/linux-backup-project"), "daily")
    assert line_daily.startswith("0 2 * * * cp -rp ")
    assert r"\%Y-\%m-\%d_\%H-\%M-\%S" in line_daily

    line_test = build_cron_line(Path("/home/user/linux-backup-project"), "test")
    assert line_test.startswith("* * * * * cp -rp ")


def test_backup_workflow_check_then_run_and_demo_restore(tmp_path: Path) -> None:
    src = _make_sample_source(tmp_path)
    proj = tmp_path / "linux-backup-project"

    # Read-only check before running shows Phase 1 PASS and Phases 2-5 FAIL
    check_res = run_backup_workflow(source_dir=src, project_dir=proj, apply=False)
    by_phase = {r.phase: r.status for r in check_res}
    assert by_phase["Phase 1"] == "PASS"
    assert by_phase["Phase 2"] == "FAIL"
    assert by_phase["Phase 5"] == "FAIL"
    assert by_phase["Phase 6-7"] == "SKIPPED"
    assert not proj.exists()

    # Run with demo_restore (must leave original source untouched and restore workspace copy)
    run_res = run_backup_workflow(
        source_dir=src,
        project_dir=proj,
        apply=True,
        demo_restore=True,
    )
    by_phase = {r.phase: r.status for r in run_res}
    assert by_phase["Phase 1"] == "PASS"
    assert by_phase["Phase 3"] == "CHANGED"
    assert by_phase["Phase 4"] == "CHANGED"
    assert by_phase["Phase 5"] == "PASS"
    assert by_phase["Phase 6"] == "PASS"
    assert by_phase["Phase 7"] == "CHANGED"
    assert (src / "01_System_and_Processes.txt").is_file()
    assert (proj / "source_data" / "01_System_and_Processes.txt").is_file()
    assert (proj / "backups" / "current" / "01_System_and_Processes.txt").is_file()

    # Re-running is idempotent and does not nest backups/current/current_tmp
    run_again = run_backup_workflow(source_dir=src, project_dir=proj, apply=True)
    assert next(r for r in run_again if r.phase == "Phase 5").status == "PASS"
    assert not (proj / "backups" / "current" / "current_tmp").exists()
