"""CIS Ubuntu 26.04 LTS knowledge base, audit, remediation, and rollback tools."""

from __future__ import annotations

import re
from typing import Any

from cis_agent.runtime import get_runtime
from cis_agent.safety.guard import classify_command, extract_candidate_files


def cis_list_sections() -> dict[str, Any]:
    """List CIS Ubuntu 26.04 LTS benchmark sections with total and automated control counts."""
    rt = get_runtime()
    if not rt.store.is_ready():
        return {"status": "error", "message": f"KB missing at {rt.store.db_path}"}
    return {
        "status": "ok",
        "benchmark": rt.settings.cis.benchmark_name,
        "active_profile": rt.settings.cis.profile,
        "sections": rt.store.list_sections(),
    }


def cis_search_controls(
    query: str,
    section: str = "",
    profile: str = "",
    automated_only: bool = False,
    limit: int = 8,
) -> dict[str, Any]:
    """Search CIS controls by keyword, returning compact IDs, titles, and status.

    Args:
        query: Keywords to search (e.g., 'ufw', 'ssh', 'auditd', 'cramfs', 'password').
        section: Optional section number prefix to restrict search (e.g., '1', '4', '5.2').
        profile: Optional profile filter (defaults to active profile, e.g., 'L1-Workstation').
        automated_only: When true, return only Automated controls.
        limit: Maximum number of matches to return (1-25, default 8).
    """
    rt = get_runtime()
    if not rt.store.is_ready():
        return {"status": "error", "message": f"KB missing at {rt.store.db_path}"}
    use_profile = profile or rt.settings.cis.profile
    matches = rt.store.search_controls(
        query,
        section=section or None,
        profile=use_profile if use_profile != "ALL" else None,
        automated_only=automated_only,
        limit=limit,
    )
    return {"status": "ok", "query": query, "profile": use_profile, "matches": matches}


def cis_get_control(
    control_id: str,
    include_rationale: bool = False,
    include_references: bool = False,
) -> dict[str, Any]:
    """Fetch exact details for one CIS control ID from the parsed PDF knowledge base.

    Args:
        control_id: Exact CIS control ID such as '1.1.1.1' or '4.2.1'.
        include_rationale: Include rationale text if explaining why the rule matters.
        include_references: Include STIG/NIST/CIS references if requested.
    """
    rt = get_runtime()
    if not rt.store.is_ready():
        return {"status": "error", "message": f"KB missing at {rt.store.db_path}"}
    ctrl = rt.store.get_control(
        control_id,
        include_rationale=include_rationale,
        include_references=include_references,
    )
    if not ctrl:
        return {"status": "not_found", "message": f"Control '{control_id}' not found."}
    return {"status": "ok", "control": ctrl}


def _evaluate_audit_output(stdout: str, stderr: str, exit_code: int | None) -> str:
    combined = f"{stdout}\n{stderr}".lower()
    if exit_code is None:
        return "ERROR"
    if "** pass **" in combined or "audit result:\n ** pass **" in combined:
        return "PASS"
    if "** fail **" in combined:
        return "FAIL"
    return "PASS" if exit_code == 0 else "REVIEW"


def cis_run_audit(control_id: str) -> dict[str, Any]:
    """Run read-only audit scripts for a single CIS control using SafetyGuard.

    Args:
        control_id: Exact CIS control ID to audit (e.g., '1.1.1.1').
    """
    rt = get_runtime()
    if not rt.store.is_ready():
        return {"status": "error", "message": f"KB missing at {rt.store.db_path}"}
    ctrl = rt.store.get_control(control_id)
    if not ctrl:
        return {"status": "not_found", "message": f"Control '{control_id}' not found."}
    if ctrl["assessment_status"] != "Automated":
        return {
            "status": "manual",
            "control_id": control_id,
            "title": ctrl["title"],
            "result": "MANUAL",
            "message": "Manual control — review audit_text via cis_get_control.",
        }
    scripts: list[str] = ctrl.get("audit_scripts") or []
    if not scripts:
        return {
            "status": "manual",
            "control_id": control_id,
            "title": ctrl["title"],
            "result": "MANUAL",
            "message": "No standalone bash audit block extracted; inspect audit_text manually.",
        }

    # Execute only the read-only audit script(s)
    results: list[dict[str, Any]] = []
    overall = "PASS"
    for idx, script in enumerate(scripts[:3], start=1):
        # Refuse to auto-run if parser accidentally grabbed a write command
        if classify_command(script) != "read_only":
            results.append(
                {
                    "step": idx,
                    "result": "MANUAL",
                    "message": "Skipped script requiring review (not provably read-only).",
                }
            )
            overall = "MANUAL"
            continue

        res = rt.guard.execute(
            script,
            control_id=control_id,
            reason=f"CIS audit {control_id} step {idx}",
            allow_write=False,
        )
        if res.status == "unsupported_os":
            return {
                "status": "unsupported_os",
                "control_id": control_id,
                "title": ctrl["title"],
                "result": "UNSUPPORTED_OS",
                "message": res.message,
                "script_count": len(scripts),
            }
        step_verdict = (
            _evaluate_audit_output(res.stdout, res.stderr, res.exit_code)
            if res.status in ("ok", "error")
            else res.status.upper()
        )
        if step_verdict == "FAIL":
            overall = "FAIL"
        elif step_verdict not in ("PASS",) and overall == "PASS":
            overall = step_verdict
        results.append(
            {
                "step": idx,
                "result": step_verdict,
                "exit_code": res.exit_code,
                "stdout": res.stdout[:1200],
                "stderr": res.stderr[:400],
                "message": res.message,
            }
        )

    return {
        "status": "ok",
        "control_id": control_id,
        "title": ctrl["title"],
        "result": overall,
        "steps": results,
    }


def cis_run_section_audit(
    section: str,
    profile: str = "",
    automated_only: bool = True,
    limit: int = 25,
) -> dict[str, Any]:
    """Run a read-only batch audit over a CIS section and return a compact summary.

    Args:
        section: Section prefix such as '1.1', '4', or '5.2'.
        profile: Profile filter (defaults to active profile, e.g., 'L1-Workstation').
        automated_only: Audit automated controls only (default True).
        limit: Max controls to audit in one batch (default 25).
    """
    rt = get_runtime()
    if not rt.store.is_ready():
        return {"status": "error", "message": f"KB missing at {rt.store.db_path}"}
    use_profile = profile or rt.settings.cis.profile
    controls = rt.store.get_section_controls(
        section,
        profile=use_profile if use_profile != "ALL" else None,
        automated_only=automated_only,
        limit=max(1, min(int(limit), 100)),
    )
    summary: dict[str, int] = {"PASS": 0, "FAIL": 0, "MANUAL": 0, "ERROR": 0, "UNSUPPORTED_OS": 0}
    items: list[dict[str, str]] = []
    for c in controls:
        out = cis_run_audit(c["control_id"])
        verdict = str(out.get("result", "ERROR"))
        summary[verdict] = summary.get(verdict, 0) + 1
        items.append({"control_id": c["control_id"], "title": c["title"], "result": verdict})
        if verdict == "UNSUPPORTED_OS":
            break
    return {
        "status": "ok",
        "section": section,
        "profile": use_profile,
        "summary": summary,
        "findings": items,
    }


def cis_plan_remediation(control_id: str) -> dict[str, Any]:
    """Inspect proposed remediation scripts, risk level, and affected files WITHOUT changing anything.

    Args:
        control_id: Exact CIS control ID to plan remediation for.
    """
    rt = get_runtime()
    if not rt.store.is_ready():
        return {"status": "error", "message": f"KB missing at {rt.store.db_path}"}
    ctrl = rt.store.get_control(control_id)
    if not ctrl:
        return {"status": "not_found", "message": f"Control '{control_id}' not found."}
    scripts: list[str] = ctrl.get("remediation_scripts") or []
    affected: list[str] = []
    risks: list[str] = []
    for s in scripts:
        risks.append(classify_command(s))
        for f in extract_candidate_files(s):
            if f not in affected:
                affected.append(f)

    # Extra note for non-SSH workstation
    notes: list[str] = []
    if not rt.settings.cis.ssh_in_use and re.search(r"\bssh", ctrl["title"], re.IGNORECASE):
        notes.append("Note: ssh_in_use=false in config — verify whether sshd is even installed before hardening.")

    return {
        "status": "ok",
        "control_id": control_id,
        "title": ctrl["title"],
        "mode": rt.guard.mode,
        "impact": ctrl.get("impact", ""),
        "affected_files": affected,
        "risk_categories": sorted(set(risks)),
        "remediation_scripts": scripts,
        "remediation_text": (ctrl.get("remediation_text") or "")[:2000],
        "notes": notes,
    }


def cis_apply_remediation(control_id: str, step_index: int = 1) -> dict[str, Any]:
    """Apply ONE remediation script step for a CIS control via SafetyGuard, backup, and approval gate.

    Args:
        control_id: Exact CIS control ID to remediate.
        step_index: 1-based index of the remediation script block to run (default 1).
    """
    rt = get_runtime()
    if not rt.store.is_ready():
        return {"status": "error", "message": f"KB missing at {rt.store.db_path}"}
    ctrl = rt.store.get_control(control_id)
    if not ctrl:
        return {"status": "not_found", "message": f"Control '{control_id}' not found."}
    scripts: list[str] = ctrl.get("remediation_scripts") or []
    if not scripts:
        return {
            "status": "manual",
            "message": "No automated remediation script extracted; apply manually from remediation_text.",
        }
    if step_index < 1 or step_index > len(scripts):
        return {
            "status": "error",
            "message": f"step_index {step_index} out of range (1..{len(scripts)}).",
        }
    script = scripts[step_index - 1]
    res = rt.guard.execute(
        script,
        control_id=control_id,
        reason=f"CIS remediation for {control_id}: {ctrl['title']}",
        allow_write=True,
    )
    return {
        "status": res.status,
        "control_id": control_id,
        "step_index": step_index,
        "risk_category": res.risk_category,
        "exit_code": res.exit_code,
        "stdout": res.stdout,
        "stderr": res.stderr,
        "message": res.message,
    }


def cis_rollback(session_id: str = "", control_id: str = "") -> dict[str, Any]:
    """Restore backed-up configuration files from the current or a specified session.

    Args:
        session_id: Session ID to roll back (defaults to the active session).
        control_id: Optional CIS control ID to roll back selectively.
    """
    rt = get_runtime()
    sid = session_id or rt.session_id
    out = rt.backup_manager.rollback(sid, control_id or None)
    rt.audit_logger.log(
        "rollback",
        control_id=control_id or None,
        mode=rt.guard.mode,
        extra={"session_id": sid, "result": out},
    )
    return out


CIS_TOOLS = [
    cis_list_sections,
    cis_search_controls,
    cis_get_control,
    cis_run_audit,
    cis_run_section_audit,
    cis_plan_remediation,
    cis_apply_remediation,
    cis_rollback,
]
