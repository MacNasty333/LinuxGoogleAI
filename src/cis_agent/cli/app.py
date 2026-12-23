"""Main Antigravity-style REPL CLI entry point ('cis-agent')."""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from typing import Any

from prompt_toolkit import PromptSession
from prompt_toolkit.history import InMemoryHistory
from rich.console import Console
from rich.panel import Panel

from cis_agent.agent import build_root_agent, build_system_instruction, collect_agent_tools
from cis_agent.cli.commands import SlashDispatcher
from cis_agent.cli.context_tracker import ContextTracker
from cis_agent.cli.theme import make_console, render_banner
from cis_agent.config import load_settings
from cis_agent.extensibility.loader import list_skills_metadata, load_plugin_tools
from cis_agent.runtime import AgentRuntime, set_runtime
from cis_agent.safety.guard import ApprovalRequest


def build_approval_callback(console: Console):
    """Interactive [Approve / Diff / Skip] gate (with double confirmation on high-risk ops)."""

    def _approve(req: ApprovalRequest) -> bool:
        risk_color = "red" if req.require_double_confirm else "yellow"
        body = (
            f"[muted]Control:[/muted] {req.control_id or 'manual'}   "
            f"[muted]Risk:[/muted] [{risk_color}]{req.risk_category}[/{risk_color}]\n"
            f"[muted]Reason:[/muted]  {req.reason}\n"
            f"[muted]Files:[/muted]   {', '.join(req.affected_files) or 'none detected'}\n\n"
            f"[accent]Command:[/accent]\n{req.command}"
        )
        console.print(Panel(body, title="Approval Required", border_style=risk_color))
        choice = console.input("[bold]Apply change? [y]es / [n]o (default no): [/bold]").strip().lower()
        if choice not in ("y", "yes"):
            return False
        if req.require_double_confirm:
            confirm = console.input(
                "[bold red]HIGH-RISK CHANGE (firewall/PAM/sudo/SSH). Type CONFIRM to proceed: [/bold red]"
            ).strip()
            return confirm == "CONFIRM"
        return True

    return _approve


def _estimate_tools_schema_chars(rt: AgentRuntime) -> int:
    tools, _ = collect_agent_tools(rt)
    total = 0
    for t in tools:
        name = getattr(t, "__name__", type(t).__name__)
        doc = getattr(t, "__doc__", "") or ""
        total += len(name) + len(doc) + 120
    return total


def _init_tracker(rt: AgentRuntime) -> ContextTracker:
    skills_meta = list_skills_metadata(rt.settings.resolve_path(rt.settings.paths.skills_dir))
    skills_l1 = "\n".join(f"{s['name']}: {s['description']}" for s in skills_meta)
    return ContextTracker(
        num_ctx=rt.settings.llm.num_ctx,
        system_text=build_system_instruction(rt.settings),
        skills_l1_text=skills_l1,
        tools_schema_chars=_estimate_tools_schema_chars(rt),
    )


async def _run_adk_turn(rt: AgentRuntime, runner: Any, user_text: str, console: Console) -> str:
    from google.genai import types

    content = types.Content(role="user", parts=[types.Part.from_text(text=user_text)])
    final_chunks: list[str] = []
    t0 = time.monotonic()

    async for event in runner.run_async(
        user_id="local_user",
        session_id=rt.session_id,
        new_message=content,
    ):
        ev_content = getattr(event, "content", None)
        if not ev_content or not getattr(ev_content, "parts", None):
            continue
        for part in ev_content.parts:
            fc = getattr(part, "function_call", None)
            if fc is not None:
                args_str = json.dumps(dict(fc.args or {}), ensure_ascii=False)[:180]
                console.print(f"[tool]  ▸ tool[/tool] [accent]{fc.name}[/accent]([muted]{args_str}[/muted])")
            fr = getattr(part, "function_response", None)
            if fr is not None:
                resp_str = str(fr.response)[:180]
                console.print(f"[muted]    ◂ {fr.name}: {resp_str}[/muted]")
            txt = getattr(part, "text", None)
            if txt:
                final_chunks.append(txt)

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    reply = "\n".join(final_chunks).strip()
    if reply:
        console.print(Panel(reply, title=f"Assistant [muted]({elapsed_ms} ms)[/muted]", border_style="cyan"))
    return reply


def run_repl() -> None:
    console = make_console()
    settings = load_settings()
    rt = AgentRuntime.create(settings, approval_cb=build_approval_callback(console))
    set_runtime(rt)

    tracker = _init_tracker(rt)
    kb_ready = rt.store.is_ready()
    kb_count = rt.store.stats()["total_controls"] if kb_ready else 0
    skills_count = len(list_skills_metadata(settings.resolve_path(settings.paths.skills_dir)))
    plugin_tools, plugin_errs = load_plugin_tools(settings.resolve_path(settings.paths.plugins_dir))

    render_banner(
        console,
        model=settings.llm.model,
        mode=rt.guard.mode,
        profile=settings.cis.profile,
        kb_ready=kb_ready,
        kb_count=kb_count,
        skills_count=skills_count,
        plugins_count=len(plugin_tools),
        context_pct=float(tracker.breakdown()["pct"]),
    )
    for err in plugin_errs:
        console.print(f"[warn]Plugin warning:[/warn] {err}")

    adk_state: dict[str, Any] = {"runner": None, "session_ready": False}

    def _reset_runner() -> None:
        adk_state["runner"] = None
        adk_state["session_ready"] = False
        nonlocal tracker
        tracker = _init_tracker(rt)
        dispatcher.tracker = tracker

    def _ensure_runner() -> Any:
        if adk_state["runner"] is not None:
            return adk_state["runner"]
        from google.adk.runners import Runner
        from google.adk.sessions import InMemorySessionService

        agent = build_root_agent(rt)
        sess_service = InMemorySessionService()
        runner = Runner(
            agent=agent,
            app_name="linuxgoogleai",
            session_service=sess_service,
        )
        adk_state["runner"] = runner
        adk_state["sess_service"] = sess_service
        return runner

    dispatcher = SlashDispatcher(rt, console, tracker, on_reload=_reset_runner)
    session = PromptSession(history=InMemoryHistory())

    while True:
        try:
            prompt_label = f"cis-agent [{rt.guard.mode}] > "
            user_input = session.prompt(prompt_label).strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[muted]Exiting.[/muted]")
            break

        if not user_input:
            continue
        if user_input.startswith("/"):
            if not dispatcher.dispatch(user_input):
                break
            continue

        tracker.add_turn("user", user_input)
        try:
            runner = _ensure_runner()
            if not adk_state["session_ready"]:
                asyncio.run(
                    adk_state["sess_service"].create_session(
                        app_name="linuxgoogleai",
                        user_id="local_user",
                        session_id=rt.session_id,
                    )
                )
                adk_state["session_ready"] = True
            reply = asyncio.run(_run_adk_turn(rt, runner, user_input, console))
            if reply:
                tracker.add_turn("assistant", reply)
            b = tracker.breakdown()
            if float(b["pct"]) >= settings.context.warn_threshold_pct:
                console.print(
                    f"[warn]Context at {b['pct']}% ({b['total']}/{b['num_ctx']} est. tokens). "
                    "Consider /compact or /clear.[/warn]"
                )
        except ImportError:
            console.print(
                "[err]google-adk / litellm not installed in this environment.[/err]\n"
                "[muted]Slash commands (/audit, /search, /explain, /plan, /skills, /tools) still work offline![/muted]"
            )
        except Exception as exc:
            console.print(f"[err]Agent error:[/err] {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(description="LinuxGoogleAI — CIS Ubuntu 26.04 Hardening Agent")
    parser.add_argument("--tui", action="store_true", help="Launch optional Textual split-pane TUI.")
    parser.add_argument("--doctor", action="store_true", help="Run health check and exit.")
    parser.add_argument("--smoke", action="store_true", help="Include live Ollama tool-call smoke test.")
    parser.add_argument(
        "--check",
        "--audit",
        dest="check",
        action="store_true",
        help="Run consolidated L1 Workstation baseline in read-only check mode and exit.",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply consolidated L1 Workstation baseline idempotently (with backups) and exit.",
    )
    parser.add_argument(
        "--confirm-firewall",
        action="store_true",
        help="Pre-approve firewall changes (ufw / /etc/ufw/sysctl.conf) in --apply mode.",
    )
    args = parser.parse_args()

    if args.check and args.apply:
        parser.error("Use either --check/--audit or --apply, not both.")

    if args.check or args.apply:
        from cis_agent.baseline import run_baseline_cli

        raise SystemExit(
            run_baseline_cli(
                apply=args.apply,
                confirm_firewall=args.confirm_firewall,
            )
        )

    if args.doctor:
        from cis_agent.doctor import check_ollama

        settings = load_settings()
        rt = AgentRuntime.create(settings)
        info = check_ollama(settings, run_smoke_test=args.smoke)
        print(json.dumps({"kb_ready": rt.store.is_ready(), "ollama": info}, indent=2))
        return

    if args.tui:
        from cis_agent.cli.tui import launch_tui

        launch_tui()
        return

    run_repl()


if __name__ == "__main__":
    main()
