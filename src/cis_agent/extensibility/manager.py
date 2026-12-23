"""Scaffolding and installation helpers for adding skills, tools, and MCP servers."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

from cis_agent.extensibility.loader import load_mcp_config


def _slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9\-]+", "-", name.strip().lower()).strip("-")
    if not s:
        raise ValueError(f"Invalid name: '{name}'")
    return s


def scaffold_skill(skills_dir: Path, name: str, description: str = "") -> Path:
    """Create a valid ADK SKILL.md skeleton under skills/<name>/."""
    slug = _slug(name)
    target = skills_dir / slug
    target.mkdir(parents=True, exist_ok=True)
    desc = description or f"Custom security workflow for {slug}."
    skill_md = target / "SKILL.md"
    if not skill_md.exists():
        skill_md.write_text(
            f"---\nname: {slug}\ndescription: {desc}\n---\n\n"
            f"# {slug.replace('-', ' ').title()}\n\n"
            "## Steps\n"
            "1. Inspect current state using read-only tools.\n"
            "2. Look up relevant CIS controls via `cis_search_controls`.\n"
            "3. Propose changes with `cis_plan_remediation` before applying.\n",
            encoding="utf-8",
        )
    (target / "references").mkdir(exist_ok=True)
    (target / "scripts").mkdir(exist_ok=True)
    return skill_md


def install_skill_from_dir(skills_dir: Path, src_dir: Path) -> Path:
    """Copy an external SKILL.md directory into skills/."""
    if not (src_dir / "SKILL.md").is_file():
        raise FileNotFoundError(f"No SKILL.md found in {src_dir}")
    slug = _slug(src_dir.name)
    dst = skills_dir / slug
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src_dir, dst)
    return dst


def scaffold_tool_plugin(plugins_dir: Path, name: str) -> Path:
    """Create a valid Python tool plugin skeleton under plugins/tools/<name>.py."""
    slug = _slug(name).replace("-", "_")
    plugins_dir.mkdir(parents=True, exist_ok=True)
    target = plugins_dir / f"{slug}.py"
    if target.exists():
        raise FileExistsError(f"Plugin already exists: {target}")
    target.write_text(
        f'"""Custom tool plugin: {slug}."""\n\n'
        "from __future__ import annotations\n\n"
        "from typing import Any\n\n"
        "from cis_agent.runtime import get_runtime\n\n\n"
        f"def {slug}_check(target: str = '') -> dict[str, Any]:\n"
        f'    """Describe what {slug}_check inspects (used by Qwen3 for tool calling).\n\n'
        "    Args:\n"
        "        target: Optional parameter.\n"
        '    """\n'
        "    rt = get_runtime()\n"
        "    return {\n"
        '        "status": "ok",\n'
        f'        "plugin": "{slug}",\n'
        '        "target": target,\n'
        '        "mode": rt.guard.mode,\n'
        "    }\n\n\n"
        f"TOOLS = [{slug}_check]\n",
        encoding="utf-8",
    )
    return target


def add_mcp_server(
    mcp_config_path: Path,
    name: str,
    *,
    transport: str = "stdio",
    command: str = "",
    args: list[str] | None = None,
    url: str = "",
) -> dict[str, Any]:
    """Register a new stdio or HTTP MCP server in config/mcp_servers.json."""
    servers = load_mcp_config(mcp_config_path)
    entry: dict[str, Any] = {"enabled": True, "transport": transport}
    if transport == "http":
        if not url:
            raise ValueError("HTTP MCP server requires 'url'.")
        entry["url"] = url
    else:
        if not command:
            raise ValueError("stdio MCP server requires 'command'.")
        entry["command"] = command
        entry["args"] = args or []
    servers[name] = entry
    mcp_config_path.parent.mkdir(parents=True, exist_ok=True)
    mcp_config_path.write_text(json.dumps({"servers": servers}, indent=2), encoding="utf-8")
    return entry


def toggle_mcp_server(mcp_config_path: Path, name: str, enabled: bool | None = None) -> bool:
    servers = load_mcp_config(mcp_config_path)
    if name not in servers:
        raise KeyError(f"MCP server '{name}' not found.")
    new_state = (not servers[name].get("enabled", True)) if enabled is None else enabled
    servers[name]["enabled"] = new_state
    mcp_config_path.write_text(json.dumps({"servers": servers}, indent=2), encoding="utf-8")
    return new_state
