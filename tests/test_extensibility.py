"""Tests for skill metadata loading, scaffolding, Python plugin loader, and MCP registry."""

from __future__ import annotations

from pathlib import Path

from cis_agent.extensibility.loader import (
    list_skills_metadata,
    load_mcp_config,
    load_plugin_tools,
)
from cis_agent.extensibility.manager import (
    add_mcp_server,
    scaffold_skill,
    scaffold_tool_plugin,
    toggle_mcp_server,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_starter_skills_discovered() -> None:
    skills = list_skills_metadata(REPO_ROOT / "skills")
    names = {s["name"] for s in skills}
    assert {
        "cis-baseline-audit",
        "ssh-service-hygiene",
        "firewall-hardening",
        "auditd-logging",
        "skill-creator",
    }.issubset(names)
    assert all(s["description"] for s in skills)


def test_scaffold_skill_and_tool_plugin(tmp_path: Path) -> None:
    sdir = tmp_path / "skills"
    skill_md = scaffold_skill(sdir, "AppArmor Tuning", "Check AppArmor profiles.")
    assert skill_md.exists()
    meta = list_skills_metadata(sdir)
    assert meta[0]["name"] == "apparmor-tuning"

    pdir = tmp_path / "plugins"
    plugin_path = scaffold_tool_plugin(pdir, "kernel check")
    assert plugin_path.exists()
    tools, errs = load_plugin_tools(pdir)
    assert errs == []
    assert len(tools) == 1
    assert tools[0]("x")["status"] == "ok"


def test_plugin_loader_rejects_missing_docstring(tmp_path: Path) -> None:
    bad = tmp_path / "bad_plugin.py"
    bad.write_text("def nodoc():\n    return 1\n\nTOOLS = [nodoc]\n", encoding="utf-8")
    tools, errs = load_plugin_tools(tmp_path)
    assert tools == []
    assert len(errs) == 1


def test_mcp_registry_add_and_toggle(tmp_path: Path) -> None:
    cfg = tmp_path / "mcp_servers.json"
    add_mcp_server(cfg, "demo", transport="http", url="http://127.0.0.1:8080/mcp")
    servers = load_mcp_config(cfg)
    assert servers["demo"]["enabled"] is True
    assert toggle_mcp_server(cfg, "demo") is False
    assert load_mcp_config(cfg)["demo"]["enabled"] is False
