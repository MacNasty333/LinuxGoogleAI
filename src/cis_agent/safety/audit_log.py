"""Append-only JSONL audit logger for all tool calls, approvals, and rollbacks."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _truncate(text: str, limit: int = 800) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"... [truncated {len(text) - limit} chars]"


class AuditLogger:
    """Writes immutable-style append-only JSONL records of every agent action."""

    def __init__(self, log_dir: Path, session_id: str) -> None:
        self.log_dir = log_dir
        self.log_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.log_dir, 0o700)
        self.session_id = session_id
        self.log_file = self.log_dir / f"audit_{session_id}.jsonl"

    def log(
        self,
        event_type: str,
        *,
        control_id: str | None = None,
        mode: str | None = None,
        command: str | None = None,
        risk_category: str | None = None,
        approval: str | None = None,
        exit_code: int | None = None,
        output: str = "",
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "session_id": self.session_id,
            "event_type": event_type,
            "control_id": control_id,
            "mode": mode,
            "command": command,
            "risk_category": risk_category,
            "approval": approval,
            "exit_code": exit_code,
            "output_sha256": hashlib.sha256(output.encode("utf-8", errors="replace")).hexdigest()
            if output
            else None,
            "output_preview": _truncate(output) if output else "",
        }
        if extra:
            record["extra"] = extra

        with self.log_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record
