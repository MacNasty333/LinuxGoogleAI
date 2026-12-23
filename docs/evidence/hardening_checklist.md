# Hardening Checklist & Evidence Summary (Sanitized)

This document summarizes a real, sanitized end-to-end hardening run performed on a local **Ubuntu 26.04.1 LTS** workstation (CPU-only, 6C/12T, 16 GiB RAM class) using **LinuxGoogleAI** and **CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0** (`L1-Workstation` profile).

> Hostnames, usernames, local paths, internal IP addresses, raw audit logs, and full CIS control text have been omitted for public release.

---

## 1. Environment & Local AI Setup
- [x] Local Python virtualenv created at `~/.local/share/linuxgoogleai-venv` (Python 3.14.4)
- [x] Editable install with extras: `pip install -e ".[dev]"` (`google-adk`, `litellm`, `mcp`, `pydantic`, `pymupdf`, `pytest`, `PyYAML`, `rich`, `ruff`, `textual`)
- [x] Local state directories prepared (`0700`): `data/state/{backups,logs,reports}`
- [x] Original live session used local Ollama `qwen3-abliterated:4b` (2.5 GB, Q4, `<tools></tools>` XML template verified); repository default was subsequently updated to standard **`qwen3:4b`** for cleaner public reproducibility
- [x] Switched default from `8b` to `4b` after benchmarking (~37% faster end-to-end ADK tool-call turn: `108.3s` vs `171.4s` on CPU-only RAM)

## 2. Verification & Code Hardening
- [x] `SafetyGuard.classify_command()` hardened with quote- and substitution-aware parsing, safe bash audit-script support, strict `find -exec` / `apt` / `gsettings` / `useradd` / `crontab` checks, and `CONFIG_WRITE_PATTERN` / `PRIV_PAM_PATTERN` updates
- [x] Removed inconsistent `#!/` bypass in `cis_run_audit()` so every audit script passes through `SafetyGuard`
- [x] Raised `cis_run_section_audit()` cap from `50` to `100` so full Sections 1 (71) and 5 (68) evaluate without truncation
- [x] Fixed PDF-wrapped truncated filenames (23 entries) and missing `-y` flags on `apt install` (14 entries) in the local KB
- [x] Consolidated Stages 1–5 into idempotent executable CLI runner (`cis-agent --check` / `sudo cis-agent --apply`) in `src/cis_agent/baseline.py`
- [x] `pytest -v` passing, `ruff check src tests examples` clean, `cis-agent --doctor --smoke` passing
- [x] Live deterministic baseline check (`cis-agent --check`, unprivileged): **`PASS=65, CHANGED=0, SKIPPED=5, FAIL=0`** (`4.1.5` requires `sudo` for live `ufw status verbose`)

## 3. Applied Host Controls (Stages 1–5)

### Stage 1: Firewall, AppArmor & Legacy Filesystems
- [x] `ufw` installed, enabled, and active (`4.1.1`, `4.1.2`, `4.1.3` deny incoming, `4.1.5` deny routed)
- [x] `apparmor` and `apparmor-utils` installed and active (`1.3.1.1`)
- [x] Disabled unused legacy filesystem modules (`install <mod> /bin/false` + `blacklist <mod>` under `/etc/modprobe.d/60-*.conf`): `cramfs` (`1.1.1.1`), `freevxfs` (`1.1.1.2`), `hfs` (`1.1.1.3`), `hfsplus` (`1.1.1.4`), `jffs2` (`1.1.1.5`)

### Stage 2: Kernel Pointer Hardening & Local Auditing
- [x] `kernel.kptr_restrict = 2` (`1.5.8`) in `/etc/sysctl.d/60-kernel_sysctl.conf`
- [x] `auditd` and `audispd-plugins` installed, enabled, and active (`6.2.1.1`)
- [x] `net.ipv6.conf.{all,default}.accept_ra = 0` (`3.3.2.7`, `3.3.2.8`) in `/etc/sysctl.d/60-ipv6_sysctl.conf`

### Stage 3: Core Dumps & IPv4 Network `sysctl`
- [x] `fs.suid_dumpable = 0` (`1.5.4`) in `/etc/sysctl.d/60-fs_sysctl.conf`
- [x] `net.ipv4.conf.{all,default}.send_redirects = 0` (`3.3.1.4`, `3.3.1.5`)
- [x] `net.ipv4.conf.{all,default}.accept_redirects = 0` (`3.3.1.8`, `3.3.1.9`)
- [x] `net.ipv4.conf.{all,default}.log_martians = 1` (`3.3.1.16`, `3.3.1.17`)

### Stage 4: Strict Filtering, APT Hygiene, Core Limits & Cron Permissions
- [x] `net.ipv4.conf.{all,default}.rp_filter = 1` (`3.3.1.12`, `3.3.1.13`) *(set back to `2` if using a split-route VPN)*
- [x] `net.ipv4.conf.{all,default}.secure_redirects = 0` (`3.3.1.10`, `3.3.1.11`)
- [x] `net.ipv6.conf.{all,default}.accept_redirects = 0` (`3.3.2.3`, `3.3.2.4`)
- [x] `Acquire::Check-Date "true";` (`1.2.1.15`) in `/etc/apt/apt.conf.d/99-no-insecure-repositories`
- [x] `* hard core 0` (`1.5.10`) in `/etc/security/limits.d/60-limits.conf`
- [x] `/etc/crontab` set to `600 root:root` (`2.4.1.2`)
- [x] `/etc/cron.{hourly,daily,weekly,monthly,yearly,d}` set to `700 root:root` (`2.4.1.3`–`2.4.1.8`)

### Stage 5: Final Service & Logging Polish
- [x] `firewire-core` (`1.1.1.9`) disabled in `/etc/modprobe.d/60-firewire-core.conf`
- [x] `systemd-journald` configured via `/etc/systemd/journald.conf.d/60-cis.conf` (`Storage=persistent`, `Compress=yes`, `SystemMaxUse=500M`)
- [x] Warning banners updated in `/etc/issue` and `/etc/issue.net`
- [x] `avahi-daemon` and `cups` disabled and stopped (zero non-localhost listening services left)

### Already Compliant (Verified Read-Only)
- [x] `fs.protected_hardlinks=1`, `fs.protected_symlinks=1`, `kernel.yama.ptrace_scope=1`, `kernel.dmesg_restrict=1`, `kernel.randomize_va_space=2`
- [x] `net.ipv4.ip_forward=0`, `net.ipv4.tcp_syncookies=1`, `net.ipv4.icmp_echo_ignore_broadcasts=1`, `net.ipv4.icmp_ignore_bogus_error_responses=1`, `net.ipv4.conf.{all,default}.accept_source_route=0`
- [x] `net.ipv6.conf.all.forwarding=0`, `net.ipv6.conf.{all,default}.accept_source_route=0`
- [x] `/etc/passwd`, `/etc/passwd-`, `/etc/group`, `/etc/group-` (`644 root:root`); `/etc/shadow`, `/etc/shadow-`, `/etc/gshadow`, `/etc/gshadow-` (`640 root:shadow`)
- [x] `unattended-upgrades`, `rsyslog`, and `chrony` installed/active; `openssh-server` not installed

## 4. Intentionally Skipped Controls (Safety / Scope)
- [ ] `1.1.1.7` (`squashfs`) — used by Ubuntu snaps
- [ ] `1.1.1.10` (`usb_storage`) — used by USB storage devices
- [ ] Section `5.1` (SSH server) — `openssh-server` not installed on this local-terminal workstation
- [ ] `5.3.3.x` PAM & `PASS_MAX_DAYS` — skipped to avoid lockout/expiration friction on a single-user local desktop

## 5. Before vs After Automated Baseline Scan (Unprivileged)
| Metric | Before | After |
| --- | ---: | ---: |
| `PASS` | 49 | **50** |
| `FAIL` | 0 | **0** |
| `REVIEW` | 133 | 138 |
| `MANUAL` | 63 | 63 |
| `ERROR` | 6 | **0** |

> **Honest note on scanner grading:** The unprivileged automated scanner evaluates exit code `1` (e.g., `lsmod | grep` finding no loaded module) as `REVIEW` instead of `PASS`, and leaves multi-line PDF-wrapped `sysctl` scripts as `MANUAL`. That is why live verification checks (`sysctl`, `modprobe`, `ufw status verbose`, `stat`, `systemctl`) and the consolidated deterministic runner (`cis-agent --check`) are used alongside the raw DB audit runner.
