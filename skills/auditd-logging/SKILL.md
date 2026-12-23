---
name: auditd-logging
description: Verify and plan hardening for auditd, systemd-journald, and rsyslog according to CIS Ubuntu 26.04 LTS Logging and Auditing controls.
---

# Logging & Auditing (auditd / journald)

## Steps
1. Search relevant controls using `cis_search_controls("auditd")` or `cis_search_controls("journald")`.
2. Check current daemon health with `cis_run_section_audit` on the Logging & Auditing section.
3. Keep disk budget in mind (256 GiB SSD): recommend explicit `max_log_file` and `SystemMaxUse` limits so logs never exhaust root storage.
4. Always plan before modifying `/etc/audit/rules.d/` or `/etc/systemd/journald.conf`, and note whether a reboot is needed for `audit=1` kernel parameters.
