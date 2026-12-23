# CIS Benchmark Licensing & Attribution

This repository contains the **software framework** (ingestion script, query store, safety guard, baseline runner, agent configuration, and documentation) for working with **CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0**.

## What Is *Not* Included

To comply with the Center for Internet Security (CIS) Terms of Use, this public repository **does not redistribute**:
- The CIS Benchmark PDF document
- The parsed SQLite + FTS5 knowledge base (`data/cis_ubuntu_26_04.db`)
- Derived benchmark index files (`data/cis_index.json`)
- Raw system audit logs, backups, or reports (`data/state/`)

These paths are excluded in `.gitignore` and in `scripts/export_bundle.py`.

## How to Obtain & Ingest the Benchmark Yourself

1. Download the official benchmark directly from the Center for Internet Security:
   - <https://www.cisecurity.org/cis-benchmarks>
   - Reference used by this project: **CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0**
2. Review and accept the CIS Terms of Use before use or internal distribution.
3. Generate the local SQLite + FTS5 database on your own machine:
   ```bash
   source ~/.local/share/linuxgoogleai-venv/bin/activate
   pip install -e ".[ingest]"
   python scripts/ingest_cis_pdf.py \
     --pdf "/path/to/CIS_Ubuntu_Linux_26.04_LTS_Benchmark_v1.0.0.pdf" \
     --out-db "data/cis_ubuntu_26_04.db" \
     --out-index "data/cis_index.json"
   ```

## Trademark & Affiliation Notice

CIS® and CIS Benchmarks™ are registered trademarks of the Center for Internet Security, Inc. This project is an independent open-source tool and is not affiliated with, endorsed by, or certified by CIS or Canonical/Ubuntu.
