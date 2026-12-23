# LinuxGoogleAI — CIS Ubuntu Hardening Agent

[![CI](https://github.com/MacNasty333/cis-ubuntu-ai-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/MacNasty333/cis-ubuntu-ai-agent/actions/workflows/ci.yml)

**LinuxGoogleAI** (`cis-agent`) is a local, offline Linux security and hardening tool built on **Google ADK (`google-adk`)** and grounded in **CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0**.

### Core Design Lesson
- **Use deterministic Python for execution & verification:** `SafetyGuard` (`src/cis_agent/safety/guard.py`) and `BaselineRunner` (`cis-agent --check` / `sudo cis-agent --apply`) handle host checks, risk classification, backups, syntax checks, and repeatable hardening in under a second.
- **Use the local AI + FTS5 KB for lookup, explanation & planning:** A local Ollama model (default: `ollama_chat/qwen3:4b`) searches a user-built SQLite + FTS5 database of CIS controls and explains what each rule does, why it matters, and what could break on a desktop workstation before you approve anything.

> **No cloud API keys, no OAuth, and no copyrighted CIS benchmark files are included in this repository.** Bring your own licensed CIS PDF and run everything locally.

---

## End-to-End Architecture

```mermaid
flowchart LR
    A["CIS Benchmark PDF\n(user-provided, licensed)"] -->|"scripts/ingest_cis_pdf.py"| B["SQLite + FTS5 KB\ndata/cis_ubuntu_26_04.db\n(local only, gitignored)"]
    B -->|"cis_search_controls /\ncis_get_control"| C["Google ADK Agent\n+ LiteLLM + Ollama\n(qwen3:4b)"]
    C -->|"explains & proposes"| D["Deterministic SafetyGuard\naudit → plan → remediate\n(risk class + approval)"]
    D -->|"backup + syntax check\n+ JSONL audit log"| E["Ubuntu 26.04 LTS Host\n& /var/lib/cis-agent/"]
    E -->|"cis-agent --check /\n/rollback"| F["Verified State &\nSanitized Reports"]
```

### How the Process Works
1. **Ingest (local bootstrap):** `scripts/ingest_cis_pdf.py` parses your local CIS PDF into a compact SQLite + FTS5 database (`data/cis_ubuntu_26_04.db`). *(PDF scraping is a bootstrap helper — see limitations below.)*
2. **Ground & Explain:** Using progressive disclosure (compact metadata searches, single-control lookups, and 5 ADK `SKILL.md` skills), the local Ollama agent references exact benchmark controls instead of inventing IDs or commands.
3. **Gate & Apply:** All host actions pass through `SafetyGuard`:
   - Default mode is read-only **`audit`** (writes are deterministically blocked).
   - Every command is classified (`read_only`, `config_write`, `service_control`, `firewall_or_ssh`, `privilege_or_pam`, `privileged_other`).
   - Writes require explicit approval (double confirmation `CONFIRM` for firewall, SSH, PAM, and `/etc/security/` paths).
   - Affected config files are backed up with permissions/ownership before modification and validated with post-write syntax checks (`sshd -t`, `visudo -cf`, `nft -c`) with automatic rollback on failure.
   - Every action is appended to a JSONL audit log.
4. **Verify Deterministically:** `src/cis_agent/baseline.py` provides an idempotent, testable CLI runner (`cis-agent --check` / `sudo cis-agent --apply`) covering the verified, desktop-safe Level 1 Workstation subset documented in [docs/evidence/hardening_checklist.md](docs/evidence/hardening_checklist.md).

---

## Repository Layout

```text
.
├── .agents/rules/              # Context/token-discipline rules for agent sessions
├── .github/workflows/ci.yml    # GitHub Actions CI (ruff + pytest + bash -n)
├── config/
│   ├── settings.yaml           # Local LLM, CIS profile, safety, and CLI config
│   └── mcp_servers.json        # Optional MCP server registry (empty by default)
├── data/
│   └── README.md               # Local-only DB & runtime state (gitignored)
├── docs/
│   ├── CIS_LICENSING.md        # CIS copyright notice & how to obtain the PDF
│   ├── token_workflow.md       # Low-token tips for local 4B/8B KV cache
│   └── evidence/
│       └── hardening_checklist.md  # Sanitized run summary & verification table
├── examples/
│   └── file_backup_workflow.py # Standalone optional 8-phase file backup utility
├── plugins/tools/
│   └── _example_plugin.py      # Template for dynamic Python tool plugins
├── scripts/
│   ├── setup_ubuntu.sh         # Repeatable Ubuntu setup (venv, dirs, Ollama, smoke)
│   ├── ingest_cis_pdf.py       # Parse licensed CIS PDF -> SQLite + FTS5 KB
│   ├── finish_stage5.sh        # Compatibility wrapper -> cis-agent --apply
│   └── export_bundle.py        # Create a clean source tarball (excludes DB/logs)
├── skills/                     # ADK SKILL.md workflows (progressive disclosure)
│   ├── auditd-logging/
│   ├── cis-baseline-audit/
│   ├── firewall-hardening/
│   ├── skill-creator/
│   └── ssh-service-hygiene/
├── src/cis_agent/
│   ├── agent.py                # Google ADK root agent factory (adk run / adk web)
│   ├── baseline.py             # Idempotent L1 Workstation --check / --apply runner
│   ├── config.py               # Pydantic settings loader & ollama_chat/ enforcement
│   ├── doctor.py               # Ollama reachability & live tool-call smoke test
│   ├── runtime.py              # Shared runtime (settings, KB, guard, backup, log)
│   ├── cli/                    # Rich/prompt_toolkit REPL + optional Textual TUI
│   ├── extensibility/          # SkillToolset, plugin loader, MCP registry
│   ├── kb/store.py             # Read-only SQLite + FTS5 query interface
│   ├── safety/                 # SafetyGuard, BackupManager, AuditLogger
│   └── tools/                  # Built-in CIS & host inspection tools
├── tests/                      # Unit tests (KB tests skip cleanly without local DB)
├── .env.example                # Optional environment variable overrides
├── .gitignore                  # Excludes CIS DBs/PDFs, state/logs, secrets, caches
├── CONTRIBUTING.md             # Contribution & safety guidelines
├── LICENSE                     # MIT License
└── pyproject.toml              # Package metadata, extras, pytest & ruff config
```

---

## Prerequisites

- **OS:** Ubuntu 26.04.1 LTS (or compatible Ubuntu/Debian Linux; unit tests run cross-platform)
- **Python:** 3.11+ *(tested on Python 3.14.4)*
- **Ollama:** Installed locally (<https://ollama.com/install.sh>) with ~3 GiB free disk for `qwen3:4b` (or ~5 GiB for optional `qwen3:8b`)
- **Licensed CIS PDF:** Download **CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0** directly from <https://www.cisecurity.org/cis-benchmarks> (see [docs/CIS_LICENSING.md](docs/CIS_LICENSING.md))
- **Hardware note:** Tuned for CPU-only workstations (example: 6C/12T CPU, 16 GiB RAM). Expect noticeable latency on CPU-only multi-step ADK tool-call turns; use `cis-agent --check` for instant deterministic checks.

---

## Repeatable Run Order (Quick Start)

### 1. Clone and set up the environment
```bash
git clone https://github.com/MacNasty333/cis-ubuntu-ai-agent.git
cd cis-ubuntu-ai-agent
bash scripts/setup_ubuntu.sh
source ~/.local/share/linuxgoogleai-venv/bin/activate
```
*(Optional extras: `pip install -e ".[dev]"` installs `pytest`, `ruff`, `pymupdf`, and `textual`.)*

### 2. Ingest your licensed CIS Benchmark PDF
```bash
pip install -e ".[ingest]"
python scripts/ingest_cis_pdf.py \
  --pdf "/path/to/CIS_Ubuntu_Linux_26.04_LTS_Benchmark_v1.0.0.pdf" \
  --out-db "data/cis_ubuntu_26_04.db" \
  --out-index "data/cis_index.json"
```

### 3. Verify the local model & tool calling
```bash
cis-agent --doctor --smoke
```
> Keep the `ollama_chat/` prefix in `config/settings.yaml` when using Google ADK + LiteLLM to prevent tool-call loops.

### 4. Audit first (read-only)
```bash
# Instant deterministic check of the consolidated L1 Workstation baseline (no changes)
cis-agent --check

# Or launch the interactive AI agent (defaults to read-only 'audit' mode)
cis-agent
```

### 5. Apply hardening changes (requires `sudo`, backs up first)
```bash
# Idempotent consolidated baseline (prompts before firewall modifications)
sudo ~/.local/share/linuxgoogleai-venv/bin/cis-agent --apply

# Or step-by-step interactively inside the agent
sudo ~/.local/share/linuxgoogleai-venv/bin/cis-agent
```
Inside `cis-agent`:
- `/audit [section|id]` — list CIS sections or run read-only checks
- `/search <keywords>` — FTS5 search across your local CIS DB
- `/explain <control_id>` — description, rationale, impact, default value
- `/plan <control_id>` — dry-run preview of scripts, risk level, and affected files
- `/mode <audit|plan|remediate>` — switch safety mode (default: `audit`)
- `/remediate <control_id> [step]` — apply **one** step with backup + approval prompt
- `/rollback [session_id] [control_id]` — restore backed-up config files
- `/skills`, `/tools`, `/mcp` — manage ADK skills, Python plugins, and MCP servers
- `/context`, `/compact`, `/clear` — monitor/trim local KV cache usage (see [docs/token_workflow.md](docs/token_workflow.md))

### 6. Re-verify
```bash
sudo ~/.local/share/linuxgoogleai-venv/bin/cis-agent --check
```
Verified live result on the reference Ubuntu 26.04.1 LTS workstation (unprivileged check): **`PASS=65, CHANGED=0, SKIPPED=5, FAIL=0`** (running with `sudo` additionally verifies `4.1.5` live via `ufw status verbose`).

### Optional Interfaces & Example
- **Split-pane Textual TUI:** `pip install -e ".[tui]" && cis-agent --tui`
- **Google ADK dev UI:** `adk web src/` (uses `root_agent` in `src/cis_agent/agent.py`)
- **Standalone file backup example:** `python examples/file_backup_workflow.py` *(kept separate from `cis_agent`)*

---

## Development & Tests

```bash
source ~/.local/share/linuxgoogleai-venv/bin/activate
ruff check src tests examples
pytest -v
bash -n scripts/setup_ubuntu.sh scripts/finish_stage5.sh
```
Tests in `tests/test_kb.py` and the DB-backed assertions in `tests/test_agent_cli.py` automatically skip when `data/cis_ubuntu_26_04.db` is not present (e.g., on a fresh clone or CI).

---

## Honest Safety & Limitations

- **Test in a non-production environment first.** Never blindly apply every CIS control to a live server or desktop workstation. On Ubuntu desktops, disabling `squashfs` (`1.1.1.7`) breaks snaps, disabling `usb_storage` (`1.1.1.10`) breaks USB drives, strict `rp_filter=1` can break split-route VPNs, and editing PAM/`sudoers` (`5.3.3.x`) can lock you out.
- **Treat all local LLM outputs as untrusted.** Safety is enforced in deterministic Python code (`src/cis_agent/safety/`), **not** by trusting the LLM prompt. Always inspect every command shown in the approval prompt before typing `y` or `CONFIRM`.
- **PDF parsing is fragile.** Automated extraction from CIS PDFs can produce line-wrapped filenames, multi-line bash scripts, or interactive `apt install` commands missing `-y` (for example, truncated `/etc/modprobe.d/60-` paths had to be cleaned up during testing). Always review `/plan <control_id>` before applying raw extracted scripts. Real production compliance tooling should consume structured data (e.g., SCAP/OVAL/YAML).
- **Automated `cis_run_audit()` grading is conservative.** Unprivileged scans report exit code `1` (e.g., `lsmod | grep` finding no loaded module) as `REVIEW` rather than `PASS`, and leave PDF-wrapped multi-line `sysctl` scripts as `MANUAL`. Use `cis-agent --check` and direct system verification (`sysctl`, `ufw status verbose`, `stat`, `systemctl`) for accurate pass/fail confirmation.
- **Scope of verified hardening:** The sanitized run in [docs/evidence/hardening_checklist.md](docs/evidence/hardening_checklist.md) covers a selected, desktop-safe L1 Workstation subset — not 100% CIS certification.

---

## License & Transparency

This repository is licensed under the **MIT License** (see [LICENSE](LICENSE)) and was developed with AI coding assistance under human direction, review, and live system testing. The MIT license applies only to original code, scripts, and documentation in this repository; **CIS Benchmarks are copyrighted by the Center for Internet Security** and are not redistributed here. See [docs/CIS_LICENSING.md](docs/CIS_LICENSING.md).
