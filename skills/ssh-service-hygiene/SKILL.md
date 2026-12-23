---
name: ssh-service-hygiene
description: Check whether SSH server (sshd) is installed or running on this local-terminal-only workstation, disable it safely if unused, or validate sshd_config if explicitly enabled.
---

# SSH Service Hygiene (Local Workstation, No SSH)

This machine is managed from the **local Linux terminal** (`ssh_in_use: false`).

## Steps
1. Inspect service state using `host_service_status("ssh")` / `cis_search_controls("ssh")`.
2. If `ssh`/`sshd` is **not installed** or **inactive/disabled**, report PASS/not-applicable for remote SSH hardening controls — do **not** install `openssh-server`.
3. If `ssh`/`sshd` **is active** and the user confirms SSH is unused:
   - Look up the relevant CIS Services control via `cis_search_controls("ssh server")`.
   - Use `cis_plan_remediation` first; only disable/mask `ssh.service` after user approval in `remediate` mode.
4. If the user ever explicitly enables SSH later:
   - Always validate config syntax with `sshd -t` before restarting `ssh`.
