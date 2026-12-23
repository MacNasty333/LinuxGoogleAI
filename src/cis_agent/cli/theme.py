"""Dark Antigravity-inspired Rich theme and compact UI helpers."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.theme import Theme

ANTIGRAVITY_THEME = Theme(
    {
        "brand": "bold cyan",
        "accent": "bold bright_blue",
        "ok": "bold green",
        "warn": "bold yellow",
        "err": "bold red",
        "muted": "dim white",
        "mode.audit": "bold black on green",
        "mode.plan": "bold black on yellow",
        "mode.remediate": "bold white on red",
        "tool": "bold magenta",
    }
)


def make_console() -> Console:
    return Console(theme=ANTIGRAVITY_THEME, highlight=False)


def render_banner(
    console: Console,
    *,
    model: str,
    mode: str,
    profile: str,
    kb_ready: bool,
    kb_count: int,
    skills_count: int,
    plugins_count: int,
    context_pct: float,
) -> None:
    mode_style = f"mode.{mode}" if mode in ("audit", "plan", "remediate") else "warn"
    header = Text()
    header.append("LinuxGoogleAI", style="brand")
    header.append("  CIS Ubuntu 26.04 LTS Hardening Agent  ", style="muted")
    header.append(f" {mode.upper()} ", style=mode_style)

    kb_str = f"[ok]{kb_count} controls[/ok]" if kb_ready else "[err]KB missing[/err]"
    ctx_style = "err" if context_pct >= 75 else ("warn" if context_pct >= 50 else "ok")

    body = (
        f"[muted]Model:[/muted]   [accent]{model}[/accent]\n"
        f"[muted]Profile:[/muted] {profile}   "
        f"[muted]KB:[/muted] {kb_str}   "
        f"[muted]Skills:[/muted] {skills_count}   "
        f"[muted]Plugins:[/muted] {plugins_count}   "
        f"[muted]Context:[/muted] [{ctx_style}]{context_pct:.0f}%[/{ctx_style}]\n"
        f"[muted]Commands:[/muted] /audit  /remediate  /explain  /mode  /skills  /tools  /mcp  /context  /doctor  /help"
    )
    console.print(Panel(body, title=header, border_style="bright_blue", padding=(0, 1)))
