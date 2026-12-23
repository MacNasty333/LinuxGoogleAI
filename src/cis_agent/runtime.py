"""Shared runtime context linking settings, CIS KB, safety guard, backup, and audit log."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from cis_agent.config import Settings, load_settings
from cis_agent.kb.store import CISStore
from cis_agent.safety.audit_log import AuditLogger
from cis_agent.safety.backup import BackupManager
from cis_agent.safety.guard import ApprovalCallback, SafetyGuard


def new_session_id() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return f"{ts}_{uuid.uuid4().hex[:6]}"


@dataclass
class AgentRuntime:
    settings: Settings
    session_id: str
    store: CISStore
    audit_logger: AuditLogger
    backup_manager: BackupManager
    guard: SafetyGuard
    extra: dict = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        settings: Settings | None = None,
        *,
        session_id: str | None = None,
        approval_cb: ApprovalCallback | None = None,
    ) -> "AgentRuntime":
        cfg = settings or load_settings()
        sid = session_id or new_session_id()
        state_dir = cfg.get_state_dir()
        audit_logger = AuditLogger(state_dir / "logs", sid)
        backup_manager = BackupManager(state_dir / "backups")
        guard = SafetyGuard(
            mode=cfg.safety.mode,
            audit_logger=audit_logger,
            backup_manager=backup_manager,
            command_timeout_s=cfg.safety.command_timeout_s,
            max_output_chars=cfg.safety.max_output_chars,
            double_confirm_categories=cfg.safety.require_double_confirm_categories,
            approval_cb=approval_cb,
        )
        store = CISStore(cfg.resolve_path(cfg.cis.db_path))
        return cls(
            settings=cfg,
            session_id=sid,
            store=store,
            audit_logger=audit_logger,
            backup_manager=backup_manager,
            guard=guard,
        )


_ACTIVE_RUNTIME: AgentRuntime | None = None


def get_runtime() -> AgentRuntime:
    global _ACTIVE_RUNTIME
    if _ACTIVE_RUNTIME is None:
        _ACTIVE_RUNTIME = AgentRuntime.create()
    return _ACTIVE_RUNTIME


def set_runtime(rt: AgentRuntime) -> None:
    global _ACTIVE_RUNTIME
    _ACTIVE_RUNTIME = rt
