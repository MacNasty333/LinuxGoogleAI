"""Configuration loader for LinuxGoogleAI."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, field_validator


def find_project_root() -> Path:
    """Resolve the project root directory."""
    env_root = os.environ.get("CIS_AGENT_HOME")
    if env_root:
        return Path(env_root).resolve()
    # src/cis_agent/config.py -> project root is 2 levels up from src
    return Path(__file__).resolve().parents[2]


class LLMConfig(BaseModel):
    provider: str = "ollama"
    ollama_api_base: str = "http://localhost:11434"
    model: str = "ollama_chat/qwen3:4b"
    fallback_model: str = "ollama_chat/qwen3:4b"
    think: bool = False
    temperature: float = 0.1
    num_ctx: int = 8192
    num_thread: int = 6
    request_timeout_s: int = 180

    @field_validator("model", "fallback_model")
    @classmethod
    def enforce_ollama_chat_prefix(cls, v: str) -> str:
        # Prevent ADK + LiteLLM infinite tool-call loop caused by bare 'ollama/'
        if v.startswith("ollama/"):
            return "ollama_chat/" + v[len("ollama/") :]
        return v


class CISConfig(BaseModel):
    benchmark_name: str = "CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0"
    db_path: str = "data/cis_ubuntu_26_04.db"
    index_path: str = "data/cis_index.json"
    profile: Literal["L1-Workstation", "L1-Server", "L2-Workstation", "L2-Server"] = (
        "L1-Workstation"
    )
    firewall: Literal["auto", "ufw", "nftables"] = "auto"
    ssh_in_use: bool = False


class SafetyConfig(BaseModel):
    mode: Literal["audit", "plan", "remediate"] = "audit"
    state_dir: str = "/var/lib/cis-agent"
    local_state_dir: str = "data/state"
    command_timeout_s: int = 30
    max_output_chars: int = 3000
    require_double_confirm_categories: list[str] = Field(
        default_factory=lambda: ["firewall_or_ssh", "privilege_or_pam"]
    )


class ContextConfig(BaseModel):
    warn_threshold_pct: int = 75
    max_history_turns_before_hint: int = 12


class PathsConfig(BaseModel):
    skills_dir: str = "skills"
    plugins_dir: str = "plugins/tools"
    mcp_config: str = "config/mcp_servers.json"


class CLIConfig(BaseModel):
    show_tool_args: bool = True
    show_tool_timings: bool = True
    theme: str = "antigravity_dark"


class Settings(BaseModel):
    llm: LLMConfig = Field(default_factory=LLMConfig)
    cis: CISConfig = Field(default_factory=CISConfig)
    safety: SafetyConfig = Field(default_factory=SafetyConfig)
    context: ContextConfig = Field(default_factory=ContextConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)
    cli: CLIConfig = Field(default_factory=CLIConfig)
    project_root: Path = Field(default_factory=find_project_root)

    def resolve_path(self, rel_or_abs: str) -> Path:
        p = Path(rel_or_abs)
        return p if p.is_absolute() else (self.project_root / p)

    def get_state_dir(self) -> Path:
        """Return writable state directory (system dir if Linux root, else local) with 0700 perms."""
        if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0:
            d = Path(self.safety.state_dir)
        else:
            d = self.resolve_path(self.safety.local_state_dir)
        d.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(d, 0o700)
        return d


def load_settings(config_path: Path | None = None) -> Settings:
    """Load settings.yaml with safe environment overrides."""
    root = find_project_root()
    path = config_path or (root / "config" / "settings.yaml")
    data: dict = {}
    if path.exists():
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            data = raw

    settings = Settings.model_validate({**data, "project_root": root})

    # Apply lightweight env overrides
    if api_base := os.environ.get("OLLAMA_API_BASE"):
        settings.llm.ollama_api_base = api_base
    if model := os.environ.get("CIS_AGENT_MODEL"):
        settings.llm.model = settings.llm.__class__.enforce_ollama_chat_prefix(model)
    if profile := os.environ.get("CIS_AGENT_PROFILE"):
        if profile in ("L1-Workstation", "L1-Server", "L2-Workstation", "L2-Server"):
            settings.cis.profile = profile  # type: ignore[assignment]
    if mode := os.environ.get("CIS_AGENT_MODE"):
        if mode in ("audit", "plan", "remediate"):
            settings.safety.mode = mode  # type: ignore[assignment]

    return settings
