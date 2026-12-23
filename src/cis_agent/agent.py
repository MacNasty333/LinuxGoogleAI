"""Google ADK root agent factory (compatible with 'adk run', 'adk web', and cis-agent CLI)."""

from __future__ import annotations

import os
from typing import Any

from cis_agent.config import Settings
from cis_agent.extensibility.loader import (
    build_adk_skill_toolset,
    build_mcp_toolsets,
    load_plugin_tools,
)
from cis_agent.runtime import AgentRuntime, get_runtime
from cis_agent.tools.cis_tools import CIS_TOOLS
from cis_agent.tools.host_tools import HOST_TOOLS


def build_system_instruction(settings: Settings) -> str:
    """Short, structured system instruction tuned for local 8B/4B Qwen3 models."""
    ssh_note = (
        "SSH is in use; validate sshd_config with sshd -t before restarts."
        if settings.cis.ssh_in_use
        else "Local terminal only (no SSH). Do NOT install openssh-server; check if sshd is unused/disabled."
    )
    return (
        "You are LinuxGoogleAI, a local Ubuntu 26.04.1 LTS security & hardening assistant "
        f"grounded in {settings.cis.benchmark_name}.\n"
        f"Active profile: {settings.cis.profile} | Firewall: {settings.cis.firewall} | "
        f"Safety mode: {settings.safety.mode}.\n"
        f"{ssh_note}\n\n"
        "Rules:\n"
        "1. NEVER invent CIS control IDs, audit commands, or remediation scripts. "
        "Always query cis_search_controls or cis_get_control first.\n"
        "2. Be concise and token-disciplined: ask for targeted controls, not entire sections.\n"
        "3. Start read-only (audit). Before suggesting any change, call cis_plan_remediation.\n"
        "4. Never try to bypass SafetyGuard or approval prompts.\n"
        "5. When a user asks to add a workflow or tool, load the 'skill-creator' skill.\n"
    )


def collect_agent_tools(rt: AgentRuntime) -> tuple[list[Any], list[str]]:
    """Assemble built-in CIS/host tools, dynamic plugins, ADK SkillToolset, and MCP toolsets."""
    tools: list[Any] = [*CIS_TOOLS, *HOST_TOOLS]
    warnings: list[str] = []

    plugin_tools, plugin_errs = load_plugin_tools(rt.settings.resolve_path(rt.settings.paths.plugins_dir))
    tools.extend(plugin_tools)
    warnings.extend(plugin_errs)

    skill_ts = build_adk_skill_toolset(rt.settings.resolve_path(rt.settings.paths.skills_dir))
    if skill_ts is not None:
        tools.append(skill_ts)

    mcp_ts, mcp_warns = build_mcp_toolsets(rt.settings.resolve_path(rt.settings.paths.mcp_config))
    tools.extend(mcp_ts)
    warnings.extend(mcp_warns)

    return tools, warnings


def build_root_agent(rt: AgentRuntime | None = None) -> Any:
    """Create the Google ADK Agent backed by Ollama via LiteLLM ('ollama_chat/')."""
    from google.adk.agents import Agent
    from google.adk.models.lite_llm import LiteLlm

    runtime = rt or get_runtime()
    os.environ.setdefault("OLLAMA_API_BASE", runtime.settings.llm.ollama_api_base)

    model_name = runtime.settings.llm.model
    if not model_name.startswith("ollama_chat/") and runtime.settings.llm.provider == "ollama":
        model_name = "ollama_chat/" + model_name.removeprefix("ollama/")

    # Pass lean Qwen3 / Ollama options via LiteLLM
    llm_kwargs: dict[str, Any] = {
        "model": model_name,
        "temperature": runtime.settings.llm.temperature,
        "timeout": runtime.settings.llm.request_timeout_s,
    }
    if runtime.settings.llm.provider == "ollama":
        extra_body: dict[str, Any] = {
            "options": {
                "num_ctx": runtime.settings.llm.num_ctx,
                "num_thread": runtime.settings.llm.num_thread,
            }
        }
        if not runtime.settings.llm.think:
            extra_body["think"] = False
        llm_kwargs["extra_body"] = extra_body

    tools, _warnings = collect_agent_tools(runtime)
    return Agent(
        model=LiteLlm(**llm_kwargs),
        name="linux_google_ai_cis_agent",
        description="Local CIS Ubuntu 26.04.1 LTS security and hardening agent.",
        instruction=build_system_instruction(runtime.settings),
        tools=tools,
    )


def __getattr__(name: str) -> Any:
    """Lazy-export 'root_agent' for 'adk run' and 'adk web' without heavy import at module load."""
    if name == "root_agent":
        return build_root_agent()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
