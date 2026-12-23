"""8-phase file backup workflow consolidated from LINUX FINAL PROJECT-FILE BACKUP SYSTEM.

Implements Phases 1-8 from commands_data_entry.txt / PROJECT_INSTRUCTIONS.txt
against the actual source_data/ layout on disk (8 .txt reference files) while
never mutating the original folder under ~/Documents/.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

Status = Literal["PASS", "FAIL", "CHANGED", "SKIPPED"]

DEFAULT_SOURCE_DIR = (
    Path.home() / "Documents" / "LINUX FINAL PROJECT-FILE BACKUP SYSTEM" / "source_data"
)
DEFAULT_PROJECT_DIR = Path.home() / "linux-backup-project"
DEMO_FILENAME = "01_System_and_Processes.txt"


@dataclass
class PhaseResult:
    phase: str
    title: str
    status: Status
    detail: str = ""


def build_cron_line(project_dir: Path, schedule: Literal["test", "daily"] = "daily") -> str:
    """Return a single-line cp -rp crontab entry with properly escaped '\\%'."""
    expr = "* * * * *" if schedule == "test" else "0 2 * * *"
    src = project_dir / "source_data"
    dst = project_dir / "backups" / "archive" / r"commands_backup_$(date +\%Y-\%m-\%d_\%H-\%M-\%S)"
    return f"{expr} cp -rp {src} {dst}"


def _list_files_rel(root: Path) -> dict[str, int]:
    if not root.exists():
        return {}
    return {
        str(p.relative_to(root)): p.stat().st_size
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _cron_active() -> tuple[bool, str]:
    if shutil.which("systemctl") is None:
        return False, "systemctl unavailable"
    res = subprocess.run(
        ["systemctl", "is-active", "cron"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    state = (res.stdout or res.stderr).strip() or "unknown"
    return state == "active", state


def _read_crontab() -> str:
    res = subprocess.run(
        ["crontab", "-l"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if res.returncode != 0:
        return ""
    return res.stdout


def _install_cron_entry(project_dir: Path, schedule: Literal["test", "daily"]) -> tuple[bool, str]:
    """Idempotently install/update the project's single-line crontab entry."""
    new_line = build_cron_line(project_dir, schedule)
    existing = _read_crontab()
    marker = str(project_dir / "source_data")
    kept = [ln for ln in existing.splitlines() if marker not in ln]
    if existing.strip() and new_line in existing.splitlines():
        return False, f"Already installed ({schedule}): {new_line}"
    updated = "\n".join(kept + [new_line]).strip() + "\n"
    proc = subprocess.run(
        ["crontab", "-"],
        input=updated,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"crontab install failed: {proc.stderr.strip()}")
    return True, f"Installed ({schedule}): {new_line}"


def run_backup_workflow(
    *,
    source_dir: Path = DEFAULT_SOURCE_DIR,
    project_dir: Path = DEFAULT_PROJECT_DIR,
    apply: bool = False,
    demo_restore: bool = False,
    cron_schedule: Literal["test", "daily"] | None = None,
    install_cron: bool = False,
) -> list[PhaseResult]:
    """Execute Phases 1-8 in check (read-only) or run (apply) mode."""
    results: list[PhaseResult] = []
    work_src = project_dir / "source_data"
    backups_dir = project_dir / "backups"
    staging_dir = backups_dir / "staging"
    archive_dir = backups_dir / "archive"
    current_dir = backups_dir / "current"

    # Phase 1: Navigation & Source Inspection
    src_files = _list_files_rel(source_dir)
    if not src_files:
        results.append(PhaseResult("Phase 1", "Inspect source_data", "FAIL", f"No files found in {source_dir}"))
        return results
    sample = source_dir / DEMO_FILENAME
    sample_note = f"; preview ok ({DEMO_FILENAME})" if sample.is_file() else ""
    results.append(
        PhaseResult(
            "Phase 1",
            "Inspect source_data",
            "PASS",
            f"{len(src_files)} file(s) in {source_dir}{sample_note}",
        )
    )

    if not apply:
        # Read-only check of workspace state
        dirs_ok = staging_dir.is_dir() and archive_dir.is_dir()
        results.append(
            PhaseResult(
                "Phase 2",
                "Backup directories (staging/archive)",
                "PASS" if dirs_ok else "FAIL",
                f"{backups_dir} {'exists' if dirs_ok else 'missing (run with --backup-run)'}",
            )
        )
        ws_files = _list_files_rel(work_src)
        ws_ok = ws_files == src_files
        results.append(
            PhaseResult(
                "Phase 3",
                "Workspace copy (cp -rp)",
                "PASS" if ws_ok else "FAIL",
                f"{len(ws_files)}/{len(src_files)} files match in {work_src}" if ws_files else f"Not yet copied to {work_src}",
            )
        )
        archives = sorted(p.name for p in archive_dir.iterdir() if p.is_dir()) if archive_dir.is_dir() else []
        results.append(
            PhaseResult(
                "Phase 4",
                "Timestamped archive & current mirror",
                "PASS" if archives and current_dir.is_dir() else "FAIL",
                f"{len(archives)} archive(s); current={'present' if current_dir.is_dir() else 'missing'}",
            )
        )
        cur_files = _list_files_rel(current_dir)
        cur_ok = bool(cur_files) and cur_files == src_files
        results.append(
            PhaseResult(
                "Phase 5",
                "Verify backup contents",
                "PASS" if cur_ok else "FAIL",
                f"{len(cur_files)}/{len(src_files)} files match in {current_dir}",
            )
        )
        results.append(
            PhaseResult(
                "Phase 6-7",
                "Delete/restore simulation",
                "SKIPPED",
                "Dry-run mode (pass --backup-run --demo-restore to test on workspace copy)",
            )
        )
    else:
        # Phase 2: Create dedicated backup directories (and sync workspace source_data copy)
        created_dirs = not (staging_dir.is_dir() and archive_dir.is_dir() and work_src.is_dir())
        staging_dir.mkdir(parents=True, exist_ok=True)
        archive_dir.mkdir(parents=True, exist_ok=True)
        # Never mutate original source under ~/Documents/; keep a working copy inside project_dir
        if source_dir.resolve() != work_src.resolve():
            if work_src.exists():
                shutil.rmtree(work_src)
            shutil.copytree(source_dir, work_src, copy_function=shutil.copy2)
        results.append(
            PhaseResult(
                "Phase 2",
                "Backup directories (staging/archive)",
                "CHANGED" if created_dirs else "PASS",
                f"Prepared {staging_dir} and {archive_dir}",
            )
        )

        # Phase 3: Recursive copy preserving metadata (cp -rp equivalent)
        staged_copy = staging_dir / "source_data"
        if staged_copy.exists():
            shutil.rmtree(staged_copy)
        shutil.copytree(work_src, staged_copy, copy_function=shutil.copy2)
        results.append(
            PhaseResult(
                "Phase 3",
                "Recursive copy to staging (cp -rp)",
                "CHANGED",
                f"Copied {len(src_files)} file(s) to {staged_copy}",
            )
        )

        # Phase 4: Move to timestamped archive & atomically refresh backups/current mirror
        ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        archive_target = archive_dir / f"commands_backup_{ts}"
        if archive_target.exists():
            # Ensure unique name if re-run within the same second
            archive_target = archive_dir / f"commands_backup_{ts}_{os.getpid()}"
        shutil.move(str(staged_copy), str(archive_target))

        current_tmp = staging_dir / "current_tmp"
        if current_tmp.exists():
            shutil.rmtree(current_tmp)
        shutil.copytree(archive_target, current_tmp, copy_function=shutil.copy2)
        old_current = staging_dir / "current_old"
        if old_current.exists():
            shutil.rmtree(old_current)
        if current_dir.exists():
            shutil.move(str(current_dir), str(old_current))
        shutil.move(str(current_tmp), str(current_dir))
        if old_current.exists():
            shutil.rmtree(old_current)
        results.append(
            PhaseResult(
                "Phase 4",
                "Timestamped archive & current mirror",
                "CHANGED",
                f"Archived to {archive_target.name}; updated {current_dir}",
            )
        )

        # Phase 5: Verify backup contents match source_data
        cur_files = _list_files_rel(current_dir)
        arc_files = _list_files_rel(archive_target)
        if cur_files == src_files and arc_files == src_files:
            results.append(
                PhaseResult(
                    "Phase 5",
                    "Verify backup contents",
                    "PASS",
                    f"Verified {len(cur_files)}/{len(src_files)} files (names & sizes match)",
                )
            )
        else:
            results.append(
                PhaseResult(
                    "Phase 5",
                    "Verify backup contents",
                    "FAIL",
                    f"Mismatch: src={len(src_files)} current={len(cur_files)} archive={len(arc_files)}",
                )
            )

        # Phase 6 & 7: Optional delete/restore simulation strictly on workspace copy
        if demo_restore:
            target = work_src / DEMO_FILENAME
            backup_copy = current_dir / DEMO_FILENAME
            if not backup_copy.is_file():
                results.append(
                    PhaseResult("Phase 6-7", "Delete/restore simulation", "FAIL", f"Missing backup copy {backup_copy}")
                )
            else:
                if target.exists():
                    target.unlink()
                missing_ok = not target.exists() and backup_copy.is_file()
                if missing_ok:
                    shutil.copy2(backup_copy, target)
                restored_ok = target.is_file() and target.stat().st_size == backup_copy.stat().st_size
                results.append(
                    PhaseResult(
                        "Phase 6",
                        "Simulate accidental deletion",
                        "PASS" if missing_ok else "FAIL",
                        f"Deleted {target.name} from workspace copy; intact in backups/current",
                    )
                )
                results.append(
                    PhaseResult(
                        "Phase 7",
                        "Restore deleted file (cp -p)",
                        "CHANGED" if restored_ok else "FAIL",
                        f"Restored {target} ({target.stat().st_size} bytes)" if restored_ok else "Restore failed",
                    )
                )
        else:
            results.append(
                PhaseResult(
                    "Phase 6-7",
                    "Delete/restore simulation",
                    "SKIPPED",
                    "Pass --demo-restore to run delete/restore check on workspace copy",
                )
            )

    # Phase 8: Cron status + schedule entry preview / optional install
    cron_ok, cron_state = _cron_active()
    sched = cron_schedule or "daily"
    expected_line = build_cron_line(project_dir, sched)
    if install_cron:
        if not cron_ok:
            results.append(PhaseResult("Phase 8", "Cron automated backup", "FAIL", f"cron service is {cron_state}"))
        else:
            try:
                changed, msg = _install_cron_entry(project_dir, sched)
                results.append(
                    PhaseResult("Phase 8", "Cron automated backup", "CHANGED" if changed else "PASS", msg)
                )
            except Exception as exc:
                results.append(PhaseResult("Phase 8", "Cron automated backup", "FAIL", str(exc)))
    else:
        existing = _read_crontab()
        installed = expected_line in existing.splitlines()
        note = (
            f"cron={cron_state}; entry installed"
            if installed
            else f"cron={cron_state}; preview: {expected_line}"
        )
        results.append(PhaseResult("Phase 8", "Cron automated backup", "PASS" if cron_ok else "FAIL", note))

    return results


def run_backup_cli(
    *,
    apply: bool = False,
    demo_restore: bool = False,
    cron_schedule: Literal["test", "daily"] = "daily",
    install_cron: bool = False,
    source_dir: Path | None = None,
    project_dir: Path | None = None,
) -> int:
    src = source_dir or DEFAULT_SOURCE_DIR
    proj = project_dir or DEFAULT_PROJECT_DIR
    mode_label = "RUN" if apply else "CHECK (read-only)"
    print(f"=== Linux File Backup Workflow (Phases 1-8) [{mode_label}] ===")
    print(f"Source:    {src}")
    print(f"Workspace: {proj}\n")

    results = run_backup_workflow(
        source_dir=src,
        project_dir=proj,
        apply=apply,
        demo_restore=demo_restore,
        cron_schedule=cron_schedule,
        install_cron=install_cron,
    )
    for r in results:
        detail = f" — {r.detail}" if r.detail else ""
        print(f"[{r.status:<7}] {r.phase:<9} {r.title}{detail}")

    counts = {"PASS": 0, "FAIL": 0, "CHANGED": 0, "SKIPPED": 0}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    print(
        f"\nSummary: PASS={counts['PASS']} CHANGED={counts['CHANGED']} "
        f"SKIPPED={counts['SKIPPED']} FAIL={counts['FAIL']} (total={len(results)})"
    )
    return 1 if counts["FAIL"] > 0 else 0


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Standalone 8-phase Linux file backup workflow.")
    parser.add_argument("--run", action="store_true", help="Apply backup workflow (default: read-only check).")
    parser.add_argument("--demo-restore", action="store_true", help="Simulate delete/restore on workspace copy.")
    parser.add_argument("--cron", choices=("test", "daily"), default="daily", help="Phase 8 cron schedule.")
    parser.add_argument("--install-cron", action="store_true", help="Install/update user crontab entry.")
    parser.add_argument("--source", type=Path, default=None, help="Override source_data directory.")
    parser.add_argument("--dest", type=Path, default=None, help="Override workspace directory.")
    args = parser.parse_args()
    raise SystemExit(
        run_backup_cli(
            apply=args.run,
            demo_restore=args.demo_restore,
            cron_schedule=args.cron,
            install_cron=args.install_cron,
            source_dir=args.source,
            project_dir=args.dest,
        )
    )


if __name__ == "__main__":
    main()
