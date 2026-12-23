---
name: firewall-hardening
description: Auto-detect ufw vs nftables on Ubuntu 26.04 LTS and guide safe Level 1 Workstation host firewall auditing and hardening.
---

# Host Firewall Hardening (Auto-Detect)

## Steps
1. Call `host_firewall_status()` to detect whether `ufw` or `nftables` is installed and active.
2. Search CIS firewall controls with `cis_search_controls("ufw")` or `cis_search_controls("nftables")` matching the detected active stack (avoid running two conflicting firewall managers simultaneously!).
3. For a local workstation (no SSH):
   - Default incoming policy: `deny`
   - Default outgoing policy: `allow` (or loopback-aware workstation policy)
   - Loopback traffic (`lo`) allowed; spoofed loopback denied.
4. Always run `cis_plan_remediation` and show exact proposed commands before enabling/modifying rules; firewall changes always trigger **double confirmation** and backup snapshotting.
