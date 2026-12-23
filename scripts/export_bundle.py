#!/usr/bin/env python3
"""Create a clean transfer bundle (.tar.gz) excluding venvs, caches, and logs."""

from __future__ import annotations

import argparse
import tarfile
from datetime import datetime, timezone
from pathlib import Path

EXCLUDE_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "dist", "build", "state", "reports", "logs", "backups"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo", ".tmp", ".bak", ".pdf", ".db"}


def should_include(path: Path, root: Path) -> bool:
    rel = path.relative_to(root)
    if any(part in EXCLUDE_DIRS for part in rel.parts):
        return False
    if path.suffix in EXCLUDE_SUFFIXES:
        return False
    if path.name == ".env":
        return False
    return True


def export_bundle(root: Path, out_file: Path) -> int:
    out_file.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with tarfile.open(out_file, "w:gz") as tf:
        for p in sorted(root.rglob("*")):
            if p.is_file() and should_include(p, root):
                arcname = Path("LinuxGoogleAI") / p.relative_to(root)
                tf.add(p, arcname=str(arcname))
                count += 1
    return count


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    ts = datetime.now(timezone.utc).strftime("%Y%m%d")
    parser = argparse.ArgumentParser(description="Export clean LinuxGoogleAI tarball for Ubuntu.")
    parser.add_argument(
        "--out",
        type=Path,
        default=root / "dist" / f"LinuxGoogleAI_{ts}.tar.gz",
        help="Output .tar.gz path.",
    )
    args = parser.parse_args()
    n = export_bundle(root, args.out)
    size_mb = args.out.stat().st_size / (1024 * 1024)
    print(f"Bundled {n} files -> {args.out} ({size_mb:.2f} MiB)")


if __name__ == "__main__":
    main()
