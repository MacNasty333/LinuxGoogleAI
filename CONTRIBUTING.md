# Contributing

Contributions that improve safety enforcement, audit accuracy, documentation, or test coverage are welcome.

## Before Opening a Pull Request

1. **Never commit restricted or host-specific files:**
   - Do **not** commit CIS Benchmark PDFs, parsed SQLite databases (`data/*.db`), or `data/cis_index.json`.
   - Do **not** commit runtime logs, backups, audit reports (`data/state/`), `.env` files, usernames, hostnames, internal IP addresses, or API keys.
2. **Keep safety deterministic:**
   - Any new tool or remediation flow must pass through `SafetyGuard` (`src/cis_agent/safety/guard.py`). Do not rely on LLM system prompts alone to block destructive or privileged commands.
   - Maintain read-only `audit` mode as the default.
3. **Run checks locally:**
   ```bash
   source ~/.local/share/linuxgoogleai-venv/bin/activate
   ruff check src tests
   pytest -v
   bash -n scripts/setup_ubuntu.sh scripts/finish_stage5.sh
   ```
4. **Adding skills or plugins:**
   - Place reusable agent workflows under `skills/<name>/SKILL.md` (see `skills/skill-creator/SKILL.md`).
   - Place custom Python tools under `plugins/tools/<name>.py` exporting a `TOOLS = [...]` list with clear type hints and docstrings.
