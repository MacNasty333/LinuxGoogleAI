"""Interactive slash-command dispatcher for the Antigravity-style CLI."""

from __future__ import annotations

import json
import shlex
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from cis_agent.agent import build_system_instruction
from cis_agent.cli.context_tracker import ContextTracker
from cis_agent.doctor import check_ollama
from cis_agent.extensibility.loader import (
    list_skills_metadata,
    load_mcp_config,
    load_plugin_tools,
)
from cis_agent.extensibility.manager import (
    add_mcp_server,
    install_skill_from_dir,
    scaffold_skill,
    scaffold_tool_plugin,
    toggle_mcp_server,
)
from cis_agent.runtime import AgentRuntime
from cis_agent.tools.cis_tools import (
    cis_apply_remediation,
    cis_get_control,
    cis_list_sections,
    cis_plan_remediation,
    cis_rollback,
    cis_run_audit,
    cis_run_section_audit,
    cis_search_controls,
)

HELP_TEXT = """[brand]Slash Commands[/brand]
  /audit [section|id]               Run read-only CIS audit (or list sections)
  /search <query>                   Fast FTS5 lookup in CIS Ubuntu 26.04 KB
  /explain <control_id>             Show description, rationale, impact, default
  /plan <control_id>                Show proposed remediation scripts & risk
  /remediate <control_id> [step]    Apply remediation step (requires remediate mode + approval)
  /rollback [session_id] [ctrl_id]  Restore backed-up config files
  /mode <audit|plan|remediate>      Switch deterministic safety mode
  /profile <L1-Workstation|...>     Switch active CIS benchmark profile
  /model [ollama_chat/model]        Inspect or switch local Ollama model
  /skills [list|new <name>|add <p>] Manage ADK SKILL.md skills
  /tools [list|new <name>|reload]   Manage Python plugin tools
  /mcp [list|add ...|toggle <name>] Manage MCP server registry
  /context                          Show approximate token/context budget breakdown
  /compact                          Compress older conversation turns to free KV cache
  /clear                            Reset conversation history
  /doctor [--smoke]                 Check KB, Ollama, prefix, and tool-call smoke test
  /export [md|json]                 Export last audit findings to <state_dir>/reports/
  /help                             Show this help
  /quit                             Exit cis-agent"""


class SlashDispatcher:
    def __init__(
        self,
        rt: AgentRuntime,
        console: Console,
        tracker: ContextTracker,
        *,
        on_reload: Any = None,
    ) -> None:
        self.rt = rt
        self.console = console
        self.tracker = tracker
        self.on_reload = on_reload
        self.last_audit: dict[str, Any] | None = None

    def dispatch(self, line: str) -> bool:
        """Handle a slash command. Returns False if CLI should exit."""
        try:
            parts = shlex.split(line.strip())
        except ValueError as exc:
            self.console.print(f"[err]Parse error:[/err] {exc}")
            return True
        if not parts:
            return True
        cmd = parts[0].lower()
        args = parts[1:]

        handlers = {
            "/help": self._help,
            "/quit": self._quit,
            "/exit": self._quit,
            "/mode": self._mode,
            "/profile": self._profile,
            "/model": self._model,
            "/audit": self._audit,
            "/search": self._search,
            "/explain": self._explain,
            "/plan": self._plan,
            "/remediate": self._remediate,
            "/rollback": self._rollback,
            "/skills": self._skills,
            "/tools": self._tools,
            "/mcp": self._mcp,
            "/context": self._context,
            "/compact": self._compact,
            "/clear": self._clear,
            "/doctor": self._doctor,
            "/export": self._export,
        }
        fn = handlers.get(cmd)
        if fn is None:
            self.console.print(f"[warn]Unknown command:[/warn] {cmd} (try /help)")
            return True
        return fn(args)

    def _help(self, _args: list[str]) -> bool:
        self.console.print(Panel(HELP_TEXT, border_style="bright_blue"))
        return True

    def _quit(self, _args: list[str]) -> bool:
        return False

    def _mode(self, args: list[str]) -> bool:
        if not args:
            self.console.print(f"Active safety mode: [accent]{self.rt.guard.mode}[/accent]")
            return True
        mode = args[0].lower()
        if mode not in ("audit", "plan", "remediate"):
            self.console.print("[err]Mode must be one of: audit, plan, remediate[/err]")
            return True
        self.rt.guard.set_mode(mode)  # type: ignore[arg-type]
        self.rt.settings.safety.mode = mode  # type: ignore[assignment]
        self.tracker.system_text = build_system_instruction(self.rt.settings)
        self.console.print(f"Safety mode set to [mode.{mode}] {mode.upper()} [/mode.{mode}]")
        return True

    def _profile(self, args: list[str]) -> bool:
        valid = ("L1-Workstation", "L1-Server", "L2-Workstation", "L2-Server")
        if not args:
            self.console.print(f"Active profile: [accent]{self.rt.settings.cis.profile}[/accent]")
            return True
        if args[0] not in valid:
            self.console.print(f"[err]Valid profiles:[/err] {', '.join(valid)}")
            return True
        self.rt.settings.cis.profile = args[0]  # type: ignore[assignment]
        self.tracker.system_text = build_system_instruction(self.rt.settings)
        self.console.print(f"Profile set to [ok]{args[0]}[/ok]")
        return True

    def _model(self, args: list[str]) -> bool:
        if not args:
            self.console.print(
                f"Active model:   [accent]{self.rt.settings.llm.model}[/accent]\n"
                f"Fast fallback:  [muted]{self.rt.settings.llm.fallback_model}[/muted]\n"
                f"num_ctx/thread: {self.rt.settings.llm.num_ctx} / {self.rt.settings.llm.num_thread} "
                f"(think={self.rt.settings.llm.think})"
            )
            return True
        new_model = args[0]
        if new_model == "fast":
            new_model = self.rt.settings.llm.fallback_model
        elif new_model.startswith("ollama/"):
            new_model = "ollama_chat/" + new_model[len("ollama/") :]
        elif "/" not in new_model or (
            not new_model.startswith("ollama_chat/") and self.rt.settings.llm.provider == "ollama"
        ):
            new_model = f"ollama_chat/{new_model}"
        self.rt.settings.llm.model = new_model
        if self.on_reload:
            self.on_reload()
        self.console.print(f"Model switched to [ok]{new_model}[/ok]")
        return True

    def _search(self, args: list[str]) -> bool:
        if not args:
            self.console.print("[warn]Usage:[/warn] /search <keywords>")
            return True
        res = cis_search_controls(" ".join(args), limit=12)
        if res.get("status") != "ok":
            self.console.print(f"[err]{res.get('message')}[/err]")
            return True
        table = Table(title=f"CIS Search: {' '.join(args)} ({res['profile']})", border_style="bright_blue")
        table.add_column("ID", style="accent", no_wrap=True)
        table.add_column("Title")
        table.add_column("Type", no_wrap=True)
        table.add_column("Page", justify="right", style="muted")
        for m in res["matches"]:
            table.add_row(m["control_id"], m["title"], m["assessment_status"], str(m["page_start"]))
        self.console.print(table)
        return True

    def _explain(self, args: list[str]) -> bool:
        if not args:
            self.console.print("[warn]Usage:[/warn] /explain <control_id>")
            return True
        res = cis_get_control(args[0], include_rationale=True)
        if res.get("status") != "ok":
            self.console.print(f"[err]{res.get('message')}[/err]")
            return True
        c = res["control"]
        body = (
            f"[brand]{c['control_id']} — {c['title']}[/brand]\n"
            f"[muted]Status:[/muted] {c['assessment_status']} | "
            f"[muted]Profiles:[/muted] {', '.join(c['profiles'])} | "
            f"[muted]Pages:[/muted] {c['page_start']}–{c['page_end']}\n\n"
            f"[accent]Description:[/accent]\n{c['description'][:900]}\n\n"
            f"[accent]Rationale:[/accent]\n{(c.get('rationale') or 'N/A')[:900]}\n\n"
            f"[accent]Impact:[/accent] {c.get('impact') or 'None listed'}\n"
            f"[accent]Default:[/accent] {c.get('default_value') or 'N/A'}"
        )
        self.console.print(Panel(body, border_style="cyan"))
        return True

    def _audit(self, args: list[str]) -> bool:
        if not args:
            res = cis_list_sections()
            if res.get("status") != "ok":
                self.console.print(f"[err]{res.get('message')}[/err]")
                return True
            table = Table(title="CIS Ubuntu 26.04 LTS Sections", border_style="bright_blue")
            table.add_column("Sec", style="accent")
            table.add_column("Title")
            table.add_column("Total", justify="right")
            table.add_column("Automated", justify="right", style="ok")
            for s in res["sections"]:
                table.add_row(s["section_id"], s["section_title"], str(s["total"]), str(s["automated"]))
            self.console.print(table)
            return True

        target = args[0]
        if target.count(".") >= 2:
            res = cis_run_audit(target)
            self.last_audit = res
            self.console.print(
                Panel(
                    json.dumps(res, indent=2)[:2500],
                    title=f"Audit {target} — {res.get('result', res.get('status'))}",
                    border_style="green" if res.get("result") == "PASS" else "yellow",
                )
            )
            return True

        res = cis_run_section_audit(target, limit=100)
        self.last_audit = res
        table = Table(title=f"Audit Section {target} ({res.get('profile')})", border_style="bright_blue")
        table.add_column("ID", style="accent", no_wrap=True)
        table.add_column("Title")
        table.add_column("Result", no_wrap=True)
        for item in res.get("findings", []):
            v = item["result"]
            style = "ok" if v == "PASS" else ("err" if v == "FAIL" else "warn")
            table.add_row(item["control_id"], item["title"], f"[{style}]{v}[/{style}]")
        self.console.print(table)
        self.console.print(f"[muted]Summary:[/muted] {res.get('summary')}")
        return True

    def _plan(self, args: list[str]) -> bool:
        if not args:
            self.console.print("[warn]Usage:[/warn] /plan <control_id>")
            return True
        res = cis_plan_remediation(args[0])
        if res.get("status") != "ok":
            self.console.print(f"[err]{res.get('message')}[/err]")
            return True
        scripts_preview = "\n\n---\n".join(res["remediation_scripts"][:2]) or "(no bash block extracted)"
        body = (
            f"[brand]{res['control_id']} — {res['title']}[/brand]\n"
            f"[muted]Risk categories:[/muted] {', '.join(res['risk_categories']) or 'none'}\n"
            f"[muted]Affected files:[/muted] {', '.join(res['affected_files']) or 'none detected'}\n"
            + (f"[warn]{' | '.join(res['notes'])}[/warn]\n" if res["notes"] else "")
            + f"\n[accent]Proposed remediation script(s):[/accent]\n{scripts_preview[:2000]}"
        )
        self.console.print(Panel(body, title="Remediation Plan (Dry Run)", border_style="yellow"))
        return True

    def _remediate(self, args: list[str]) -> bool:
        if not args:
            self.console.print("[warn]Usage:[/warn] /remediate <control_id> [step_index]")
            return True
        step = int(args[1]) if len(args) > 1 and args[1].isdigit() else 1
        res = cis_apply_remediation(args[0], step_index=step)
        color = "green" if res.get("status") == "ok" else ("yellow" if res.get("status") in ("dry_run", "blocked") else "red")
        self.console.print(Panel(json.dumps(res, indent=2)[:2000], title=f"Remediate {args[0]}", border_style=color))
        return True

    def _rollback(self, args: list[str]) -> bool:
        sid = args[0] if args else self.rt.session_id
        cid = args[1] if len(args) > 1 else ""
        res = cis_rollback(sid, cid)
        self.console.print(Panel(json.dumps(res, indent=2), title=f"Rollback {sid}", border_style="yellow"))
        return True

    def _skills(self, args: list[str]) -> bool:
        sdir = self.rt.settings.resolve_path(self.rt.settings.paths.skills_dir)
        sub = args[0].lower() if args else "list"
        if sub == "list":
            items = list_skills_metadata(sdir)
            table = Table(title="ADK Skills (SKILL.md)", border_style="bright_blue")
            table.add_column("Name", style="accent", no_wrap=True)
            table.add_column("Description")
            for it in items:
                table.add_row(it["name"], it["description"])
            self.console.print(table)
        elif sub == "new" and len(args) >= 2:
            desc = " ".join(args[2:]) if len(args) > 2 else ""
            path = scaffold_skill(sdir, args[1], desc)
            if self.on_reload:
                self.on_reload()
            self.console.print(f"[ok]Created skill:[/ok] {path}")
        elif sub == "add" and len(args) >= 2:
            dst = install_skill_from_dir(sdir, Path(args[1]))
            if self.on_reload:
                self.on_reload()
            self.console.print(f"[ok]Installed skill:[/ok] {dst}")
        else:
            self.console.print("[warn]Usage:[/warn] /skills [list | new <name> [desc] | add <path>]")
        return True

    def _tools(self, args: list[str]) -> bool:
        pdir = self.rt.settings.resolve_path(self.rt.settings.paths.plugins_dir)
        sub = args[0].lower() if args else "list"
        if sub == "list":
            ptools, errs = load_plugin_tools(pdir)
            self.console.print(f"[accent]Loaded plugin tools:[/accent] {[t.__name__ for t in ptools] or 'none'}")
            for e in errs:
                self.console.print(f"[warn]  {e}[/warn]")
        elif sub == "new" and len(args) >= 2:
            path = scaffold_tool_plugin(pdir, args[1])
            self.console.print(f"[ok]Created tool plugin:[/ok] {path}  (edit then run /tools reload)")
        elif sub == "reload":
            if self.on_reload:
                self.on_reload()
            ptools, errs = load_plugin_tools(pdir)
            self.console.print(f"[ok]Reloaded {len(ptools)} plugin tool(s).[/ok]")
            for e in errs:
                self.console.print(f"[warn]  {e}[/warn]")
        else:
            self.console.print("[warn]Usage:[/warn] /tools [list | new <name> | reload]")
        return True

    def _mcp(self, args: list[str]) -> bool:
        mpath = self.rt.settings.resolve_path(self.rt.settings.paths.mcp_config)
        sub = args[0].lower() if args else "list"
        if sub == "list":
            servers = load_mcp_config(mpath)
            if not servers:
                self.console.print("[muted]No MCP servers configured. Use /mcp add <name> stdio <cmd> [args...] or http <url>.[/muted]")
                return True
            table = Table(title="MCP Servers", border_style="bright_blue")
            table.add_column("Name", style="accent")
            table.add_column("Transport")
            table.add_column("Enabled")
            table.add_column("Target")
            for k, v in servers.items():
                tgt = v.get("url") or f"{v.get('command', '')} {' '.join(v.get('args', []))}".strip()
                table.add_row(k, v.get("transport", "stdio"), str(v.get("enabled", True)), tgt)
            self.console.print(table)
        elif sub == "add" and len(args) >= 4:
            name, transport = args[1], args[2].lower()
            if transport == "http":
                entry = add_mcp_server(mpath, name, transport="http", url=args[3])
            else:
                entry = add_mcp_server(mpath, name, transport="stdio", command=args[3], args=args[4:])
            if self.on_reload:
                self.on_reload()
            self.console.print(f"[ok]Added MCP server '{name}':[/ok] {entry}")
        elif sub == "toggle" and len(args) >= 2:
            state = toggle_mcp_server(mpath, args[1])
            if self.on_reload:
                self.on_reload()
            self.console.print(f"MCP server '{args[1]}' enabled={state}")
        else:
            self.console.print("[warn]Usage:[/warn] /mcp [list | add <name> <stdio|http> <cmd|url> [args...] | toggle <name>]")
        return True

    def _context(self, _args: list[str]) -> bool:
        b = self.tracker.breakdown()
        table = Table(title="Context & Token Budget (est.)", border_style="bright_blue")
        table.add_column("Component")
        table.add_column("Tokens", justify="right", style="accent")
        table.add_row("System Instruction", str(b["system"]))
        table.add_row("Skills L1 Metadata", str(b["skills_l1"]))
        table.add_row("Tool Schemas", str(b["tools_schema"]))
        table.add_row("Conversation History", str(b["history"]))
        table.add_row("[bold]Total / Limit[/bold]", f"[bold]{b['total']} / {b['num_ctx']} ({b['pct']}%)[/bold]")
        self.console.print(table)
        return True

    def _compact(self, _args: list[str]) -> bool:
        msg = self.tracker.compact()
        self.console.print(f"[ok]{msg}[/ok]")
        return True

    def _clear(self, _args: list[str]) -> bool:
        self.tracker.clear()
        self.console.print("[ok]Conversation history cleared.[/ok]")
        return True

    def _doctor(self, args: list[str]) -> bool:
        smoke = "--smoke" in args
        kb_info = self.rt.store.stats() if self.rt.store.is_ready() else {"error": "KB missing"}
        ollama = check_ollama(self.rt.settings, run_smoke_test=smoke)
        body = (
            f"[accent]KB:[/accent] {kb_info}\n"
            f"[accent]Ollama reachable:[/accent] {ollama['reachable']} ({ollama['ollama_base']})\n"
            f"[accent]Model:[/accent] {ollama['configured_model']} | prefix_ok={ollama['prefix_ok']} | installed={ollama['model_installed']}\n"
            f"[accent]Smoke test:[/accent] {ollama['smoke_test']}\n"
            + (f"[warn]Ollama note:[/warn] {ollama['error']}\n" if "error" in ollama else "")
            + f"[accent]State dir:[/accent] {self.rt.settings.get_state_dir()}"
        )
        self.console.print(Panel(body, title="LinuxGoogleAI Doctor", border_style="cyan"))
        return True

    def _export(self, args: list[str]) -> bool:
        if not self.last_audit:
            self.console.print("[warn]No audit findings yet in this session. Run /audit first.[/warn]")
            return True
        fmt = (args[0].lower() if args else "json")
        rdir = self.rt.settings.get_state_dir() / "reports"
        rdir.mkdir(parents=True, exist_ok=True)
        out_path = rdir / f"audit_{self.rt.session_id}.{fmt}"
        if fmt == "md":
            lines = [f"# CIS Audit Report ({self.rt.session_id})", ""]
            for item in self.last_audit.get("findings", []):
                lines.append(f"- **{item['result']}** `{item['control_id']}` — {item['title']}")
            out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        else:
            out_path.write_text(json.dumps(self.last_audit, indent=2), encoding="utf-8")
        self.console.print(f"[ok]Exported report:[/ok] {out_path}")
        return True
