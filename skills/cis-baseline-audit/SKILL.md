---
name: cis-baseline-audit
description: Scope and run a read-only CIS Ubuntu 26.04 LTS Level 1 Workstation audit section-by-section, then prioritize findings without modifying the host.
---

# CIS Baseline Audit Workflow

Use this skill when the user asks to audit the system, inspect compliance, or plan hardening.

## Steps
1. Call `host_overview()` once to confirm Ubuntu version, firewall stack (`ufw`/`nftables`), and active services.
2. Call `cis_list_sections()` to view available benchmark sections (1–7).
3. Audit one section at a time using `cis_run_section_audit(section, profile="L1-Workstation", automated_only=True)` to keep tool output compact.
4. For any `FAIL` control, call `cis_get_control(control_id)` only when explaining details or preparing a remediation plan.
5. Group findings by risk:
   - **High:** Firewall, privilege escalation (`sudo`), authentication/PAM, unowned/world-writable sensitive files.
   - **Medium:** Unused services (including unused `sshd`), kernel `sysctl`, `auditd` rules.
   - **Low:** Warning banners, filesystem module hardening, informational settings.
6. Never switch modes or apply changes automatically; ask the user which control ID to remediate first.
