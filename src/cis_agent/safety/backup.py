"""File backup and one-command rollback manager."""

from __future__ import annotations

import json
import os
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class BackupManager:
    """Snapshots config files (with metadata) before remediation and restores them on rollback."""

    def __init__(self, backup_root: Path) -> None:
        self.backup_root = backup_root
        self.backup_root.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.backup_root, 0o700)

    def _session_dir(self, session_id: str) -> Path:
        d = self.backup_root / session_id
        d.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(d, 0o700)
        return d

    def _manifest_path(self, session_id: str) -> Path:
        return self._session_dir(session_id) / "manifest.json"

    def _load_manifest(self, session_id: str) -> list[dict[str, Any]]:
        mp = self._manifest_path(session_id)
        if not mp.exists():
            return []
        try:
            data = json.loads(mp.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except json.JSONDecodeError:
            return []

    def _save_manifest(self, session_id: str, entries: list[dict[str, Any]]) -> None:
        mp = self._manifest_path(session_id)
        mp.write_text(json.dumps(entries, indent=2), encoding="utf-8")

    def snapshot_files(
        self,
        session_id: str,
        control_id: str,
        file_paths: list[str | Path],
    ) -> list[dict[str, Any]]:
        """Back up existing files (or record non-existence) before modifying them."""
        sdir = self._session_dir(session_id)
        manifest = self._load_manifest(session_id)
        created: list[dict[str, Any]] = []
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

        for idx, raw_path in enumerate(file_paths):
            src = Path(raw_path)
            entry: dict[str, Any] = {
                "ts": ts,
                "control_id": control_id,
                "original_path": str(src),
                "existed": src.exists(),
                "backup_file": None,
                "mode": None,
                "uid": None,
                "gid": None,
            }
            if src.exists() and src.is_file():
                st = src.stat()
                safe_name = f"{control_id.replace('.', '_')}_{ts}_{idx}_{src.name}.bak"
                dst = sdir / safe_name
                shutil.copy2(src, dst)
                entry["backup_file"] = str(dst)
                entry["mode"] = stat.S_IMODE(st.st_mode)
                entry["uid"] = getattr(st, "st_uid", None)
                entry["gid"] = getattr(st, "st_gid", None)
            manifest.append(entry)
            created.append(entry)

        self._save_manifest(session_id, manifest)
        return created

    def list_sessions(self) -> list[str]:
        if not self.backup_root.exists():
            return []
        return sorted(
            [p.name for p in self.backup_root.iterdir() if p.is_dir() and (p / "manifest.json").exists()]
        )

    def rollback(
        self,
        session_id: str,
        control_id: str | None = None,
    ) -> dict[str, Any]:
        """Restore backed-up files in reverse chronological order."""
        manifest = self._load_manifest(session_id)
        if not manifest:
            return {"status": "error", "message": f"No backups found for session '{session_id}'."}

        restored: list[str] = []
        removed: list[str] = []
        errors: list[str] = []

        # Restore newest-to-oldest so the earliest state for each file wins
        for entry in reversed(manifest):
            if control_id and entry.get("control_id") != control_id:
                continue
            orig = Path(entry["original_path"])
            try:
                if entry.get("existed"):
                    bak = Path(entry["backup_file"])
                    if not bak.exists():
                        errors.append(f"Missing backup file: {bak}")
                        continue
                    orig.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(bak, orig)
                    if entry.get("mode") is not None:
                        os.chmod(orig, entry["mode"])
                    if (
                        os.name == "posix"
                        and hasattr(os, "geteuid")
                        and os.geteuid() == 0
                        and entry.get("uid") is not None
                        and entry.get("gid") is not None
                    ):
                        os.chown(orig, entry["uid"], entry["gid"])
                    restored.append(str(orig))
                else:
                    if orig.exists() and orig.is_file():
                        orig.unlink()
                        removed.append(str(orig))
            except OSError as exc:
                errors.append(f"{orig}: {exc}")

        status = "ok" if not errors else "partial"
        return {
            "status": status,
            "session_id": session_id,
            "control_id": control_id,
            "restored": restored,
            "removed": removed,
            "errors": errors,
        }
