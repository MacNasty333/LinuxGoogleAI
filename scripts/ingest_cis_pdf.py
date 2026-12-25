#!/usr/bin/env python3
"""Parse CIS_Ubuntu_Linux_26.04_LTS_Benchmark_v1.0.0.pdf into SQLite + FTS5 KB.

Usage:
    python scripts/ingest_cis_pdf.py \
        --pdf "/path/to/CIS_Ubuntu_Linux_26.04_LTS_Benchmark_v1.0.0.pdf" \
        --out-db "data/cis_ubuntu_26_04.db" \
        --out-index "data/cis_index.json"
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

import pymupdf

SECTION_TITLES = {
    "1": "Initial Setup",
    "2": "Services",
    "3": "Network",
    "4": "Host Based Firewall",
    "5": "Access Control",
    "6": "Logging and Auditing",
    "7": "System Maintenance",
}

HEADER_NOISE = re.compile(r"^\s*(Page\s+\d+\s*|Internal Only\s*-\s*General\s*)$", re.IGNORECASE)
# Matches e.g. "1.1.1.1 Ensure cramfs kernel module is not available (Automated)"
CONTROL_HEADER_RE = re.compile(
    r"^\s*(\d+(?:\.\d+){1,5})\s+(.+?)\s*\((Automated|Manual)\)\s*$"
)
# Some headers wrap across two lines before "(Automated)" or "(Manual)"
CONTROL_START_RE = re.compile(r"^\s*(\d+(?:\.\d+){2,5})\s+([A-Z].*)$")
FIELD_NAMES = [
    "Profile Applicability:",
    "Description:",
    "Rationale:",
    "Impact:",
    "Audit:",
    "Remediation:",
    "Default Value:",
    "References:",
    "Additional Information:",
    "CIS Controls:",
]
FIELD_RE = re.compile(
    r"^\s*(" + "|".join(re.escape(f) for f in FIELD_NAMES) + r")\s*$"
)
APPENDIX_RE = re.compile(r"^\s*Appendix:\s+", re.IGNORECASE)
PROFILE_RE = re.compile(r"Level\s+([12])\s*-\s*(Server|Workstation)", re.IGNORECASE)
SHEBANG_RE = re.compile(r"^\s*#!/usr/bin/env bash|^\s*#!/bin/bash|^\s*#!/bin/sh")
CMD_PROMPT_RE = re.compile(r"^\s*#\s+(\S.*)$")


def make_sort_key(control_id: str) -> str:
    parts = [int(p) for p in control_id.split(".") if p.isdigit()]
    return ".".join(f"{p:03d}" for p in parts)


PROSE_STOP_RE = re.compile(
    r"^(?:Nothing\b|Example\b|Verify\b|Run\b|Note\s*:|Output\b|The above\b|If\b|Then\b|"
    r"Ensure\b|-\s*(?:OR|IF)\s*-|\d+\.\s+[A-Z]|•|This\b|Set\b|Replace\b|Warning\b|"
    r"CAUTION\b|Default\b|Expected\b|Remember\b|In the\b|For\b|Where\b|Look\b|Check\b|"
    r"Confirm\b|Compare\b|All\b|Any\b|No\b|Only\b|An?\s+[a-z]+\b|deny\s*=|minlen\s*=|"
    r"dailyaidecheck\.|active\b|enabled\b|disabled\b|inactive\b)",
    re.IGNORECASE,
)


def _has_unbalanced_shell(text: str) -> bool:
    """Return True if single/double quotes or unquoted parens/braces are unbalanced."""
    in_sq = False
    in_dq = False
    paren = 0
    sub_stack: list[bool] = []  # saves outer in_dq when entering $(...)
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and not in_sq and i + 1 < len(text):
            i += 2
            continue
        if not in_sq and ch == "$" and i + 1 < len(text) and text[i + 1] == "(":
            sub_stack.append(in_dq)
            in_dq = False
            paren += 1
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif not in_sq and not in_dq:
            if ch == "(":
                paren += 1
            elif ch == ")" and paren > 0:
                paren -= 1
                if sub_stack and paren == len(sub_stack) - 1:
                    in_dq = sub_stack.pop()
        i += 1
    return in_sq or in_dq or paren > 0 or bool(sub_stack)


def _join_pdf_lines(prev: str, nxt: str) -> str:
    """Join a PDF-wrapped shell command line cleanly."""
    if prev.endswith("\\"):
        return prev[:-1] + nxt
    # Mid-word / mid-regex / mid-flag wrap (e.g. 'cut -d= -' + 'f2', '(_|-' + ')core', '\\h' + '+)?')
    in_quote = _has_unbalanced_shell(prev)
    if in_quote and (
        prev.endswith(("-", "_", "\\", "/", "|", "(", "[", "{", ",", ":", "=", "+", "?"))
        or re.search(r"\\[a-zA-Z]$", prev)
        or (nxt and nxt[0] in (")", "]", "}", "+", "*", "?", ",", ":", "=", "/", "-"))
    ):
        return prev + nxt
    if prev.endswith(("kea-", "systemd-journal-", "(-")):
        return prev + nxt
    if prev.endswith("-") and not prev.endswith("--") and not re.search(r"\s-$", prev):
        return prev + nxt
    return prev + " " + nxt


def _looks_like_cmd_continuation(prev: str, nxt: str) -> bool:
    """Return True when `nxt` is clearly a PDF-wrapped continuation of `prev`."""
    st = nxt.strip()
    if not st or st.startswith("#"):
        return False
    if prev.endswith(("\\", "|", "&&", "||", "--")):
        return True
    if _has_unbalanced_shell(prev):
        return True
    if re.search(r"(?:^|\s)(?:grep|egrep|fgrep|awk|sed|stat|xargs|cut|tr|find)$", prev):
        return True
    if prev.endswith(("-", "/")) and not st.startswith("#"):
        if not PROSE_STOP_RE.match(st):
            return True
    if re.match(r"^(?:grep|egrep|fgrep|awk|sed|cut|tr|sort|uniq|xargs|head|tail|wc|'|\"|\||&&|\|\|)", st):
        if not PROSE_STOP_RE.match(st):
            return True
    return False


_BASH_CODE_START_RE = re.compile(
    r"^(?:for|while|until|if|elif|else|fi|done|do|case|esac|then|local|export|readonly|"
    r"declare|typeset|unset|return|exit|continue|break|shift|printf|echo|grep|egrep|fgrep|"
    r"awk|sed|cut|tr|sort|uniq|find|stat|chmod|chown|ls|cat|read|test|\[|\[\[|\{|\}|#|"
    r"[A-Za-z_][A-Za-z0-9_]*\+?=\"|\s*$)"
)


def _repair_pdf_wrapped_shebang(lines: list[str]) -> list[str]:
    """Repair PDF-wrapped here-strings, case '|' lines, and inline comment wraps inside bash blocks."""
    out: list[str] = []
    idx = 0
    while idx < len(lines):
        cur = lines[idx]
        stripped = cur.strip()
        # Join trailing '<<<' (e.g. 2.3.2.1) or trailing '|' inside a case pattern (e.g. 6.1.3.1)
        if stripped.endswith(("<<<", "|")) and not stripped.startswith("#") and idx + 1 < len(lines):
            nxt = lines[idx + 1].strip()
            if nxt and not nxt.startswith("#"):
                out.append(f"{cur.rstrip()} {nxt}")
                idx += 2
                continue
        # Re-comment wrapped continuation of a real inline '  # comment text' (e.g. 7.2.11)
        m_cmt = re.search(r"\s+#\s+(.+)$", cur)
        if m_cmt and not stripped.startswith("#") and idx + 1 < len(lines):
            comment_part = m_cmt.group(1).strip()
            if (
                comment_part
                and not any(tok in comment_part for tok in ("}", "\\", '"', "'"))
                and not comment_part.endswith((".", "!", "?", ";", ":", ")"))
            ):
                nxt = lines[idx + 1].strip()
                if (
                    nxt
                    and not nxt.startswith(('"', "'"))
                    and not _BASH_CODE_START_RE.match(nxt)
                    and "=" not in nxt.split()[0]
                    and "$(" not in nxt
                    and not nxt.endswith((";", "\\", "{", "}", "then", "do", "done", "fi"))
                ):
                    out.append(cur)
                    out.append(f"# {nxt}")
                    idx += 2
                    continue
        out.append(cur)
        idx += 1
    return out


def extract_bash_blocks(text: str) -> list[str]:
    """Extract bash scripts (#!/... blocks or contiguous '# cmd' lines) from text."""
    lines = text.splitlines()
    blocks: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if SHEBANG_RE.match(line):
            buf = [line.rstrip()]
            brace_depth = 0
            saw_brace = False
            loop_depth = 0
            i += 1
            while i < len(lines):
                nxt = lines[i]
                stripped = nxt.strip()
                # Track standalone outer block braces only (ignore ${var} parameter expansions)
                if stripped == "{":
                    saw_brace = True
                    brace_depth += 1
                elif stripped == "}" and saw_brace:
                    brace_depth -= 1
                elif re.match(r"^(?:for|while|until)\b", stripped):
                    loop_depth += 1
                elif re.match(r"^done\b", stripped) and loop_depth > 0:
                    loop_depth -= 1

                # End of script heuristics when outside braces and loops
                if brace_depth <= 0 and loop_depth <= 0 and (
                    re.match(
                        r"^(If |Then |Verify |Note:|Run the following|Ensure |Example |The above|Output |Nothing should|\d+\.\s+[A-Z])",
                        stripped,
                    )
                    or (saw_brace and stripped == "")
                ):
                    if saw_brace and stripped == "":
                        break
                    if not saw_brace and stripped.startswith("#"):
                        buf.append(nxt.rstrip())
                        i += 1
                        continue
                    if not stripped:
                        buf.append("")
                        i += 1
                        continue
                    break
                buf.append(nxt.rstrip())
                if saw_brace and brace_depth == 0 and stripped == "}":
                    i += 1
                    break
                i += 1
            script = "\n".join(_repair_pdf_wrapped_shebang(buf)).strip()
            if len(script) > 10:
                blocks.append(script)
            continue

        m = CMD_PROMPT_RE.match(line)
        if m:
            cmd = m.group(1).strip()
            # Filter out descriptive comments that aren't commands
            if cmd and not cmd.startswith(("Note", "Example", "If ", "This ", "Set ")):
                # Multi-line shell loop starting at '# for ...' / '# while ...' / '# until ...'
                if re.match(r"^(?:for|while|until)\b", cmd) and not re.search(r"\bdone\s*$", cmd):
                    loop_buf = [cmd]
                    loop_depth = 1
                    while i + 1 < len(lines) and loop_depth > 0:
                        nxt_raw = lines[i + 1]
                        nxt = nxt_raw.strip()
                        if not nxt or SHEBANG_RE.match(nxt_raw) or CMD_PROMPT_RE.match(nxt_raw):
                            break
                        if PROSE_STOP_RE.match(nxt):
                            break
                        i += 1
                        # Join PDF-wrapped 'for x in a b\nc d; do' header line cleanly
                        if re.match(r"^(?:for|while|until)\b", loop_buf[-1]) and not re.search(r"\bdo\b", loop_buf[-1]):
                            loop_buf[-1] = f"{loop_buf[-1]} {nxt}"
                            continue
                        if re.match(r"^(?:for|while|until)\b", nxt):
                            loop_depth += 1
                        if re.match(r"^done\b", nxt):
                            loop_depth -= 1
                        loop_buf.append(nxt)
                    blocks.append("\n".join(loop_buf))
                    i += 1
                    continue

                cur = cmd
                while i + 1 < len(lines):
                    nxt_raw = lines[i + 1]
                    nxt = nxt_raw.strip()
                    if not nxt or SHEBANG_RE.match(nxt_raw) or CMD_PROMPT_RE.match(nxt_raw):
                        break
                    if not cur.endswith(("\\", "|", "&&", "||", "--")) and not _has_unbalanced_shell(cur):
                        if PROSE_STOP_RE.match(nxt):
                            break
                    if _looks_like_cmd_continuation(cur, nxt):
                        cur = _join_pdf_lines(cur, nxt)
                        i += 1
                        # Guard against runaway joining if quotes were broken in PDF source
                        if len(cur) > 1200:
                            break
                    else:
                        break
                blocks.append(cur)
        i += 1
    return blocks


def clean_page_lines(text: str) -> list[str]:
    out: list[str] = []
    for raw in text.splitlines():
        if HEADER_NOISE.match(raw):
            continue
        out.append(raw.rstrip())
    return out


def parse_pdf(pdf_path: Path) -> list[dict[str, Any]]:
    doc = pymupdf.open(str(pdf_path))
    total_pages = len(doc)

    # First locate start of Section 1 controls (skip TOC pages)
    raw_lines: list[tuple[int, str]] = []
    started = False
    for page_idx in range(12, total_pages):
        lines = clean_page_lines(doc[page_idx].get_text("text"))
        page_num = page_idx + 1
        for line in lines:
            if not started:
                if CONTROL_HEADER_RE.match(line) and line.strip().startswith("1."):
                    started = True
                else:
                    continue
            if APPENDIX_RE.match(line) and page_num > 100:
                # Reached Appendix; stop collecting controls
                doc.close()
                return build_controls(raw_lines)
            raw_lines.append((page_num, line))

    doc.close()
    return build_controls(raw_lines)


def build_controls(raw_lines: list[tuple[int, str]]) -> list[dict[str, Any]]:
    """Group cleaned PDF lines into structured control records."""
    chunks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    i = 0
    n = len(raw_lines)

    while i < n:
        page_num, line = raw_lines[i]
        m = CONTROL_HEADER_RE.match(line)
        if not m and i + 1 < n:
            # Check wrapped two-line control header
            ms = CONTROL_START_RE.match(line)
            if ms and "...." not in line:
                combined = f"{line.strip()} {raw_lines[i + 1][1].strip()}"
                m2 = CONTROL_HEADER_RE.match(combined)
                if m2:
                    # Peek ahead slightly for "Profile Applicability:" to avoid false positives
                    lookahead = " ".join(x[1].strip() for x in raw_lines[i + 2 : i + 6])
                    if "Profile Applicability:" in lookahead:
                        m = m2
                        i += 1  # consume second line

        if m:
            # Confirm it's a real control (not a reference) via lookahead for Profile Applicability
            lookahead = " ".join(x[1].strip() for x in raw_lines[i + 1 : i + 6])
            if "Profile Applicability:" in lookahead:
                if current is not None:
                    chunks.append(current)
                cid = m.group(1)
                current = {
                    "control_id": cid,
                    "title": re.sub(r"\s+", " ", m.group(2)).strip(),
                    "assessment_status": m.group(3),
                    "page_start": page_num,
                    "page_end": page_num,
                    "lines": [],
                }
                i += 1
                continue

        if current is not None:
            current["page_end"] = page_num
            current["lines"].append(line)
        i += 1

    if current is not None:
        chunks.append(current)

    controls: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for ch in chunks:
        cid = ch["control_id"]
        if cid in seen_ids:
            continue
        seen_ids.add(cid)
        sec_id = cid.split(".")[0]
        fields: dict[str, list[str]] = {}
        active_field: str | None = None
        for line in ch["lines"]:
            fm = FIELD_RE.match(line)
            if fm:
                active_field = fm.group(1).rstrip(":")
                fields.setdefault(active_field, [])
                continue
            if active_field is not None:
                fields[active_field].append(line)

        prof_text = "\n".join(fields.get("Profile Applicability", []))
        profiles = sorted(
            {f"L{lvl}-{kind.title()}" for lvl, kind in PROFILE_RE.findall(prof_text)}
        )
        audit_text = "\n".join(fields.get("Audit", [])).strip()
        rem_text = "\n".join(fields.get("Remediation", [])).strip()

        controls.append(
            {
                "control_id": cid,
                "sort_key": make_sort_key(cid),
                "section_id": sec_id,
                "section_title": SECTION_TITLES.get(sec_id, f"Section {sec_id}"),
                "title": ch["title"],
                "assessment_status": ch["assessment_status"],
                "profiles": profiles,
                "description": "\n".join(fields.get("Description", [])).strip(),
                "rationale": "\n".join(fields.get("Rationale", [])).strip(),
                "impact": "\n".join(fields.get("Impact", [])).strip(),
                "audit_text": audit_text,
                "audit_scripts": extract_bash_blocks(audit_text),
                "remediation_text": rem_text,
                "remediation_scripts": extract_bash_blocks(rem_text),
                "default_value": "\n".join(fields.get("Default Value", [])).strip(),
                "references_text": "\n".join(fields.get("References", [])).strip(),
                "page_start": ch["page_start"],
                "page_end": ch["page_end"],
            }
        )

    return controls


def write_sqlite(controls: list[dict[str, Any]], db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE controls (
                control_id TEXT PRIMARY KEY,
                sort_key TEXT NOT NULL,
                section_id TEXT NOT NULL,
                section_title TEXT NOT NULL,
                title TEXT NOT NULL,
                assessment_status TEXT NOT NULL,
                profiles TEXT NOT NULL,
                description TEXT,
                rationale TEXT,
                impact TEXT,
                audit_text TEXT,
                audit_scripts TEXT,
                remediation_text TEXT,
                remediation_scripts TEXT,
                default_value TEXT,
                references_text TEXT,
                page_start INTEGER,
                page_end INTEGER
            )
            """
        )
        conn.execute(
            """
            CREATE VIRTUAL TABLE controls_fts USING fts5(
                control_id,
                title,
                description,
                rationale,
                audit_text,
                remediation_text,
                content='controls',
                content_rowid='rowid'
            )
            """
        )

        rows = [
            (
                c["control_id"],
                c["sort_key"],
                c["section_id"],
                c["section_title"],
                c["title"],
                c["assessment_status"],
                json.dumps(c["profiles"]),
                c["description"],
                c["rationale"],
                c["impact"],
                c["audit_text"],
                json.dumps(c["audit_scripts"]),
                c["remediation_text"],
                json.dumps(c["remediation_scripts"]),
                c["default_value"],
                c["references_text"],
                c["page_start"],
                c["page_end"],
            )
            for c in controls
        ]
        conn.executemany(
            """
            INSERT INTO controls VALUES (
                ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?
            )
            """,
            rows,
        )
        conn.execute("INSERT INTO controls_fts(controls_fts) VALUES('rebuild')")
        conn.execute("CREATE INDEX idx_controls_section ON controls(section_id)")
        conn.execute("CREATE INDEX idx_controls_sort ON controls(sort_key)")
        conn.commit()
    finally:
        conn.close()


def write_index(controls: list[dict[str, Any]], index_path: Path) -> None:
    index_path.parent.mkdir(parents=True, exist_ok=True)
    sections: dict[str, dict[str, Any]] = {}
    for c in controls:
        sid = c["section_id"]
        sec = sections.setdefault(
            sid,
            {
                "section_id": sid,
                "section_title": c["section_title"],
                "total": 0,
                "automated": 0,
                "manual": 0,
                "l1_workstation": 0,
            },
        )
        sec["total"] += 1
        if c["assessment_status"] == "Automated":
            sec["automated"] += 1
        else:
            sec["manual"] += 1
        if "L1-Workstation" in c["profiles"]:
            sec["l1_workstation"] += 1

    payload = {
        "benchmark": "CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0",
        "total_controls": len(controls),
        "sections": [sections[k] for k in sorted(sections, key=lambda x: int(x))],
    }
    index_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest CIS Ubuntu 26.04 PDF into SQLite FTS5.")
    parser.add_argument("--pdf", required=True, type=Path, help="Path to CIS benchmark PDF.")
    parser.add_argument(
        "--out-db",
        default=Path("data/cis_ubuntu_26_04.db"),
        type=Path,
        help="Output SQLite DB path.",
    )
    parser.add_argument(
        "--out-index",
        default=Path("data/cis_index.json"),
        type=Path,
        help="Output compact JSON section index path.",
    )
    args = parser.parse_args()

    if not args.pdf.exists():
        raise SystemExit(f"PDF not found: {args.pdf}")

    controls = parse_pdf(args.pdf)
    write_sqlite(controls, args.out_db)
    write_index(controls, args.out_index)

    auto_n = sum(1 for c in controls if c["assessment_status"] == "Automated")
    manual_n = len(controls) - auto_n
    missing_audit = sum(1 for c in controls if not c["audit_text"])
    missing_rem = sum(1 for c in controls if not c["remediation_text"])
    l1_ws = sum(1 for c in controls if "L1-Workstation" in c["profiles"])
    print(f"Parsed {len(controls)} controls -> {args.out_db}")
    print(f"  Automated: {auto_n} | Manual: {manual_n} | L1-Workstation: {l1_ws}")
    print(f"  Missing audit text: {missing_audit} | Missing remediation text: {missing_rem}")
    print(f"  Section index -> {args.out_index}")


if __name__ == "__main__":
    main()
