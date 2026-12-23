"""Tests for the parsed CIS Ubuntu 26.04 LTS SQLite + FTS5 knowledge base."""

from __future__ import annotations

from pathlib import Path

import pytest

from cis_agent.kb.store import CISStore

DB_PATH = Path(__file__).resolve().parents[1] / "data" / "cis_ubuntu_26_04.db"
pytestmark = pytest.mark.skipif(
    not DB_PATH.exists(),
    reason="Local CIS SQLite DB not present (generate via scripts/ingest_cis_pdf.py).",
)


def test_kb_has_all_seven_sections() -> None:
    store = CISStore(DB_PATH)
    assert store.is_ready(), f"Expected parsed DB at {DB_PATH}"
    stats = store.stats()
    assert stats["sections"] == 7
    assert stats["total_controls"] >= 300
    assert stats["automated"] > stats["manual"]


def test_fts_search_and_profile_filter() -> None:
    store = CISStore(DB_PATH)
    matches = store.search_controls("cramfs", profile="L1-Workstation", limit=5)
    assert any(m["control_id"] == "1.1.1.1" for m in matches)
    assert all("L1-Workstation" in m["profiles"] for m in matches)


def test_get_control_field_projection() -> None:
    store = CISStore(DB_PATH)
    lean = store.get_control("1.1.1.1", include_rationale=False)
    assert lean is not None
    assert "rationale" not in lean
    assert lean["assessment_status"] == "Automated"
    assert len(lean["audit_scripts"]) >= 1

    full = store.get_control("1.1.1.1", include_rationale=True, include_references=True)
    assert full is not None
    assert full.get("rationale")
    assert "references_text" in full
