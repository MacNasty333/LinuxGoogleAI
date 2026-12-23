"""Compact, token-lean query interface over the parsed CIS Ubuntu 26.04 SQLite DB."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


class CISStore:
    """Read-only FTS5 query interface for CIS Benchmark controls."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def is_ready(self) -> bool:
        return self.db_path.exists() and self.db_path.stat().st_size > 0

    def _connect(self) -> sqlite3.Connection:
        if not self.is_ready():
            raise FileNotFoundError(
                f"CIS knowledge base not found at {self.db_path}. "
                "Run scripts/ingest_cis_pdf.py to build it from the PDF."
            )
        conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        return conn

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM controls").fetchone()[0]
            auto = conn.execute(
                "SELECT COUNT(*) FROM controls WHERE assessment_status = 'Automated'"
            ).fetchone()[0]
            manual = conn.execute(
                "SELECT COUNT(*) FROM controls WHERE assessment_status = 'Manual'"
            ).fetchone()[0]
            sections = conn.execute(
                "SELECT COUNT(DISTINCT section_id) FROM controls"
            ).fetchone()[0]
        return {
            "total_controls": total,
            "automated": auto,
            "manual": manual,
            "sections": sections,
            "db_path": str(self.db_path),
        }

    def list_sections(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT section_id,
                       COALESCE(section_title, '') AS section_title,
                       COUNT(*) AS total,
                       SUM(CASE WHEN assessment_status = 'Automated' THEN 1 ELSE 0 END) AS automated
                FROM controls
                GROUP BY section_id, section_title
                ORDER BY CAST(section_id AS INTEGER), section_id
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def search_controls(
        self,
        query: str = "",
        *,
        section: str | None = None,
        profile: str | None = None,
        automated_only: bool = False,
        limit: int = 8,
    ) -> list[dict[str, Any]]:
        """Search controls returning compact metadata only (token-lean)."""
        limit = max(1, min(int(limit), 25))
        params: list[Any] = []
        where: list[str] = []

        if section:
            where.append("(c.control_id = ? OR c.control_id LIKE ?)")
            params.extend([section, f"{section}.%"])
        if profile:
            where.append("c.profiles LIKE ?")
            params.append(f"%{profile}%")
        if automated_only:
            where.append("c.assessment_status = 'Automated'")

        with self._connect() as conn:
            if query.strip():
                safe_q = " ".join(
                    f'"{tok}"' for tok in query.replace('"', " ").split() if tok
                )
                sql = """
                    SELECT c.control_id, c.title, c.section_id,
                           c.assessment_status, c.profiles, c.page_start
                    FROM controls_fts f
                    JOIN controls c ON c.rowid = f.rowid
                    WHERE controls_fts MATCH ?
                """
                all_params: list[Any] = [safe_q]
                if where:
                    sql += " AND " + " AND ".join(where)
                    all_params.extend(params)
                sql += " ORDER BY bm25(controls_fts) LIMIT ?"
                all_params.append(limit)
                rows = conn.execute(sql, all_params).fetchall()
            else:
                sql = """
                    SELECT c.control_id, c.title, c.section_id,
                           c.assessment_status, c.profiles, c.page_start
                    FROM controls c
                """
                if where:
                    sql += " WHERE " + " AND ".join(where)
                sql += " ORDER BY c.sort_key LIMIT ?"
                params.append(limit)
                rows = conn.execute(sql, params).fetchall()

        results: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            try:
                d["profiles"] = json.loads(d["profiles"]) if d["profiles"] else []
            except json.JSONDecodeError:
                d["profiles"] = []
            results.append(d)
        return results

    def get_control(
        self,
        control_id: str,
        *,
        include_rationale: bool = False,
        include_references: bool = False,
    ) -> dict[str, Any] | None:
        """Fetch a single CIS control with optional field projection to save tokens."""
        cols = [
            "control_id",
            "section_id",
            "section_title",
            "title",
            "assessment_status",
            "profiles",
            "description",
            "impact",
            "audit_text",
            "audit_scripts",
            "remediation_text",
            "remediation_scripts",
            "default_value",
            "page_start",
            "page_end",
        ]
        if include_rationale:
            cols.append("rationale")
        if include_references:
            cols.append("references_text")

        with self._connect() as conn:
            row = conn.execute(
                f"SELECT {', '.join(cols)} FROM controls WHERE control_id = ?",
                (control_id.strip(),),
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        for json_col in ("profiles", "audit_scripts", "remediation_scripts"):
            if json_col in d and isinstance(d[json_col], str):
                try:
                    d[json_col] = json.loads(d[json_col])
                except json.JSONDecodeError:
                    d[json_col] = []
        return d

    def get_section_controls(
        self,
        section: str,
        *,
        profile: str | None = None,
        automated_only: bool = True,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Return control IDs, titles, and audit scripts for batch section auditing."""
        where = ["(control_id = ? OR control_id LIKE ?)"]
        params: list[Any] = [section, f"{section}.%"]
        if profile:
            where.append("profiles LIKE ?")
            params.append(f"%{profile}%")
        if automated_only:
            where.append("assessment_status = 'Automated'")
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT control_id, title, assessment_status, profiles, audit_scripts
                FROM controls
                WHERE {' AND '.join(where)}
                ORDER BY sort_key
                LIMIT ?
                """,
                params,
            ).fetchall()

        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            for col in ("profiles", "audit_scripts"):
                try:
                    d[col] = json.loads(d[col]) if d[col] else []
                except json.JSONDecodeError:
                    d[col] = []
            out.append(d)
        return out
