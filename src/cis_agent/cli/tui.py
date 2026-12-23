"""Optional split-pane Textual TUI (--tui) inspired by Antigravity CLI layout."""

from __future__ import annotations

from cis_agent.cli.context_tracker import ContextTracker
from cis_agent.config import load_settings
from cis_agent.extensibility.loader import list_skills_metadata
from cis_agent.runtime import AgentRuntime, set_runtime


def launch_tui() -> None:
    try:
        from textual.app import App, ComposeResult
        from textual.containers import Horizontal, Vertical
        from textual.widgets import Footer, Header, Input, RichLog, Static
    except ImportError as exc:
        raise SystemExit(
            "Textual is not installed. Install with: pip install 'linuxgoogleai[tui]'"
        ) from exc

    settings = load_settings()
    rt = AgentRuntime.create(settings)
    set_runtime(rt)
    skills = list_skills_metadata(settings.resolve_path(settings.paths.skills_dir))
    tracker = ContextTracker(num_ctx=settings.llm.num_ctx)

    class CISAgentTUI(App):
        CSS = """
        #main { height: 1fr; }
        #chat_log { width: 3fr; border: solid cyan; padding: 0 1; }
        #sidebar { width: 1fr; border: solid dodgerblue; padding: 0 1; }
        #prompt_input { dock: bottom; }
        """
        TITLE = "LinuxGoogleAI — CIS Ubuntu 26.04 LTS"
        SUB_TITLE = f"{settings.cis.profile} | {rt.guard.mode.upper()}"

        def compose(self) -> ComposeResult:
            yield Header()
            with Horizontal(id="main"):
                yield RichLog(id="chat_log", highlight=False, markup=True)
                with Vertical(id="sidebar"):
                    yield Static(
                        f"[b]Model[/b]\n{settings.llm.model}\n\n"
                        f"[b]Mode[/b]\n{rt.guard.mode.upper()}\n\n"
                        f"[b]Profile[/b]\n{settings.cis.profile}\n\n"
                        f"[b]Firewall[/b]\n{settings.cis.firewall}\n\n"
                        f"[b]Skills ({len(skills)})[/b]\n"
                        + "\n".join(f"• {s['name']}" for s in skills),
                        id="status_box",
                    )
            yield Input(placeholder="Ask a CIS hardening question or enter /search, /explain, /plan...", id="prompt_input")
            yield Footer()

        def on_mount(self) -> None:
            log = self.query_one("#chat_log", RichLog)
            log.write("[b cyan]LinuxGoogleAI TUI ready.[/b cyan] Use /search, /explain, /plan, or exit to run full REPL.")

        def on_input_submitted(self, event: Input.Submitted) -> None:
            text = event.value.strip()
            event.input.value = ""
            if not text:
                return
            log = self.query_one("#chat_log", RichLog)
            log.write(f"[b]> {text}[/b]")
            tracker.add_turn("user", text)
            if text.startswith("/search "):
                q = text[len("/search ") :]
                matches = rt.store.search_controls(q, profile=settings.cis.profile, limit=8) if rt.store.is_ready() else []
                for m in matches:
                    log.write(f"  [cyan]{m['control_id']}[/cyan] {m['title']} ({m['assessment_status']})")
            elif text.startswith("/explain "):
                cid = text.split(maxsplit=1)[1]
                ctrl = rt.store.get_control(cid, include_rationale=True) if rt.store.is_ready() else None
                log.write(ctrl["description"][:600] if ctrl else f"Not found: {cid}")
            elif text.startswith("/plan "):
                cid = text.split(maxsplit=1)[1]
                from cis_agent.tools.cis_tools import cis_plan_remediation

                plan = cis_plan_remediation(cid)
                log.write(f"Risk: {plan.get('risk_categories')} | Files: {plan.get('affected_files')}")
            elif text in ("/quit", "/exit"):
                self.exit()
            else:
                log.write("[dim]Tip: run 'cis-agent' (default REPL) for full interactive ADK tool calls and approval prompts.[/dim]")

    CISAgentTUI().run()
