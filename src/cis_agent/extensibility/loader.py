"""Load ADK Skills (SKILL.md), Python tool plugins, and MCP servers safely."""

from __future__ import annotations

import importlib.util
import inspect
import json
import logging
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger(__name__)


def discover_skill_dirs(skills_dir: Path) -> list[Path]:
    """Return sorted directories containing a valid SKILL.md entry point."""
    if not skills_dir.exists():
        return []
    found: list[Path] = []
    for child in sorted(skills_dir.iterdir()):
        if child.is_dir() and (child / "SKILL.md").is_file():
            found.append(child)
    return found


def parse_skill_frontmatter(skill_md: Path) -> dict[str, str]:
    """Parse minimal YAML frontmatter (name, description) from SKILL.md without loading body."""
    text = skill_md.read_text(encoding="utf-8", errors="replace")
    meta: dict[str, str] = {"name": skill_md.parent.name, "description": ""}
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) >= 3:
            for line in parts[1].splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    k = k.strip().lower()
                    if k in ("name", "description"):
                        meta[k] = v.strip().strip('"').strip("'")
    return meta


def list_skills_metadata(skills_dir: Path) -> list[dict[str, str]]:
    """L1 progressive-disclosure metadata list for /skills and /context."""
    items: list[dict[str, str]] = []
    for d in discover_skill_dirs(skills_dir):
        meta = parse_skill_frontmatter(d / "SKILL.md")
        meta["path"] = str(d)
        items.append(meta)
    return items


def build_adk_skill_toolset(skills_dir: Path) -> Any | None:
    """Build Google ADK SkillToolset using load_skill_from_dir if ADK is installed."""
    skill_dirs = discover_skill_dirs(skills_dir)
    if not skill_dirs:
        return None
    try:
        from google.adk.skills import load_skill_from_dir
        from google.adk.tools.skill_toolset import SkillToolset
    except ImportError:
        logger.warning("google-adk SkillToolset not available; skipping ADK skill loading.")
        return None

    loaded_skills = []
    for sdir in skill_dirs:
        try:
            loaded_skills.append(load_skill_from_dir(sdir))
        except Exception as exc:
            logger.warning("Failed to load skill '%s': %s", sdir.name, exc)

    if not loaded_skills:
        return None
    return SkillToolset(skills=loaded_skills)


def load_plugin_tools(plugins_dir: Path) -> tuple[list[Callable[..., Any]], list[str]]:
    """Dynamically load Python tool functions from plugins/tools/*.py.

    Each plugin module should define a module-level ``TOOLS = [func1, func2]`` list.
    Functions must have a docstring so Ollama/Qwen3 generates clean tool schemas.
    """
    tools: list[Callable[..., Any]] = []
    errors: list[str] = []
    if not plugins_dir.exists():
        return tools, errors

    for py_file in sorted(plugins_dir.glob("*.py")):
        if py_file.name.startswith("_"):
            continue
        mod_name = f"cis_agent_plugin_{py_file.stem}"
        try:
            spec = importlib.util.spec_from_file_location(mod_name, py_file)
            if spec is None or spec.loader is None:
                errors.append(f"{py_file.name}: could not create import spec")
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            exported = getattr(mod, "TOOLS", None)
            if not isinstance(exported, list):
                errors.append(f"{py_file.name}: missing module-level TOOLS list")
                continue
            for fn in exported:
                if not callable(fn):
                    errors.append(f"{py_file.name}: non-callable entry in TOOLS: {fn!r}")
                    continue
                if not (inspect.getdoc(fn) or "").strip():
                    errors.append(f"{py_file.name}: tool '{fn.__name__}' missing docstring")
                    continue
                tools.append(fn)
        except Exception as exc:
            errors.append(f"{py_file.name}: {exc}")

    return tools, errors


def load_mcp_config(mcp_config_path: Path) -> dict[str, dict[str, Any]]:
    if not mcp_config_path.exists():
        return {}
    try:
        data = json.loads(mcp_config_path.read_text(encoding="utf-8"))
        servers = data.get("servers", {})
        return servers if isinstance(servers, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def build_mcp_toolsets(mcp_config_path: Path) -> tuple[list[Any], list[str]]:
    """Build ADK McpToolset instances from config/mcp_servers.json, degrading gracefully."""
    servers = load_mcp_config(mcp_config_path)
    if not servers:
        return [], []
    try:
        from google.adk.tools.mcp_tool import McpToolset
        from google.adk.tools.mcp_tool.mcp_session_manager import (
            StdioConnectionParams,
            StreamableHTTPConnectionParams,
        )
        from mcp import StdioServerParameters
    except ImportError:
        return [], ["google-adk[mcp] not installed; skipping MCP servers."]

    toolsets: list[Any] = []
    warnings: list[str] = []
    for name, cfg in servers.items():
        if not cfg.get("enabled", True):
            continue
        try:
            transport = cfg.get("transport", "stdio")
            if transport == "http":
                params = StreamableHTTPConnectionParams(url=cfg["url"])
            else:
                params = StdioConnectionParams(
                    server_params=StdioServerParameters(
                        command=cfg["command"],
                        args=cfg.get("args", []),
                        env=cfg.get("env"),
                    )
                )
            toolsets.append(McpToolset(connection_params=params))
        except Exception as exc:
            warnings.append(f"MCP '{name}' skipped: {exc}")
    return toolsets, warnings
