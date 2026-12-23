# Local Data Directory (`data/`)

This directory holds **local-only** benchmark inputs, derived databases, and unprivileged runtime state. Everything generated here is intentionally excluded from Git via `.gitignore`:

- `cis_ubuntu_26_04.db` — SQLite + FTS5 knowledge base generated locally from your licensed CIS PDF using `scripts/ingest_cis_pdf.py` (never commit — see [CIS_LICENSING.md](../docs/CIS_LICENSING.md)).
- `cis_index.json` — Section summary index generated alongside the database (excluded from Git).
- `state/` — Unprivileged runtime state (`backups/`, `logs/`, `reports/`). When run with `sudo`, `cis-agent` writes these to `/var/lib/cis-agent/` with mode `0700` instead.
