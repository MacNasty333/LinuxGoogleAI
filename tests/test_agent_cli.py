"""Tests for config validation, context tracker, and CLI slash command dispatcher."""

from __future__ import annotations

from io import StringIO
from pathlib import Path

from rich.console import Console

from cis_agent.cli.commands import SlashDispatcher
from cis_agent.cli.context_tracker import ContextTracker
from cis_agent.cli.theme import ANTIGRAVITY_THEME
from cis_agent.config import LLMConfig, load_settings
from cis_agent.runtime import AgentRuntime, set_runtime


def test_llm_config_enforces_ollama_chat_prefix() -> None:
    cfg = LLMConfig(model="ollama/qwen3:4b")
    assert cfg.model == "ollama_chat/qwen3:4b"


def test_context_tracker_compacts_history() -> None:
    t = ContextTracker(num_ctx=4096, system_text="sys" * 100)
    for i in range(8):
        t.add_turn("user", f"msg {i} " * 20)
    msg = t.compact(keep_last=2)
    assert "Compacted" in msg
    assert len(t.turns) == 3  # 1 checkpoint + 2 recent
    assert t.breakdown()["pct"] >= 0


def test_slash_commands_offline(tmp_path: Path) -> None:
    settings = load_settings()
    settings.safety.local_state_dir = str(tmp_path / "state")
    rt = AgentRuntime.create(settings)
    set_runtime(rt)

    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=120, theme=ANTIGRAVITY_THEME)
    tracker = ContextTracker(num_ctx=settings.llm.num_ctx)
    disp = SlashDispatcher(rt, console, tracker)

    assert disp.dispatch("/help") is True
    assert disp.dispatch("/search ufw") is True
    assert disp.dispatch("/explain 1.1.1.1") is True
    assert disp.dispatch("/plan 1.1.1.1") is True
    assert disp.dispatch("/skills list") is True
    assert disp.dispatch("/context") is True
    assert disp.dispatch("/mode plan") is True
    assert rt.guard.mode == "plan"
    assert disp.dispatch("/mode audit") is True
    assert disp.dispatch("/quit") is False

    out = buf.getvalue()
    assert "cis-baseline-audit" in out
    if rt.store.is_ready():
        assert "1.1.1.1" in out
