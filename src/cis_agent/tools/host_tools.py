"""Read-only Ubuntu host introspection tools and approval-gated command tool."""

from __future__ import annotations

import os
import platform
import shutil
from typing import Any

from cis_agent.runtime import get_runtime


def host_overview() -> dict[str, Any]:
    """Return a compact snapshot of OS, kernel, memory, disk, and active CIS profile."""
    rt = get_runtime()
    info: dict[str, Any] = {
        "platform": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "active_profile": rt.settings.cis.profile,
        "safety_mode": rt.guard.mode,
        "ssh_in_use": rt.settings.cis.ssh_in_use,
        "firewall_setting": rt.settings.cis.firewall,
    }
    if os.name == "posix":
        os_rel = rt.guard.execute("cat /etc/os-release", reason="Inspect Ubuntu version")
        info["os_release"] = os_rel.stdout[:500]
        mem = rt.guard.execute("free -h", reason="Check memory headroom")
        info["memory"] = mem.stdout[:400]
        disk = rt.guard.execute("df -h /", reason="Check root filesystem space")
        info["disk_root"] = disk.stdout[:300]
    else:
        info["note"] = "Running on non-Linux host; live Ubuntu inspection will execute on Ubuntu 26.04.1 LTS."
    return info


def host_firewall_status() -> dict[str, Any]:
    """Auto-detect whether ufw or nftables is installed/active on the host."""
    rt = get_runtime()
    if os.name != "posix":
        return {
            "status": "unsupported_os",
            "detected": "unknown",
            "message": "Firewall detection runs on Linux (Ubuntu 26.04.1 LTS).",
        }
    has_ufw = shutil.which("ufw") is not None
    has_nft = shutil.which("nft") is not None
    ufw_res = rt.guard.execute("ufw status verbose", reason="Check ufw status") if has_ufw else None
    nft_res = rt.guard.execute("systemctl is-active nftables", reason="Check nftables service") if has_nft else None

    ufw_active = bool(ufw_res and "status: active" in ufw_res.stdout.lower())
    nft_active = bool(nft_res and nft_res.stdout.strip() == "active")

    if ufw_active:
        detected = "ufw"
    elif nft_active:
        detected = "nftables"
    elif has_ufw:
        detected = "ufw (inactive)"
    elif has_nft:
        detected = "nftables (inactive)"
    else:
        detected = "none"

    return {
        "status": "ok",
        "detected": detected,
        "ufw_installed": has_ufw,
        "ufw_active": ufw_active,
        "nft_installed": has_nft,
        "nft_active": nft_active,
        "ufw_summary": (ufw_res.stdout[:500] if ufw_res else ""),
    }


def host_service_status(service_name: str) -> dict[str, Any]:
    """Check systemd active/enabled status of a single service (e.g., 'ssh', 'auditd', 'ufw').

    Args:
        service_name: systemd unit name without shell metacharacters.
    """
    clean = "".join(ch for ch in service_name if ch.isalnum() or ch in ("-", "_", ".", "@"))
    if not clean or clean != service_name:
        return {"status": "error", "message": "Invalid service name."}
    rt = get_runtime()
    enabled = rt.guard.execute(f"systemctl is-enabled {clean}", reason=f"Check {clean} enabled")
    active = rt.guard.execute(f"systemctl is-active {clean}", reason=f"Check {clean} active")
    if enabled.status == "unsupported_os":
        return {"status": "unsupported_os", "service": clean, "message": enabled.message}
    return {
        "status": "ok",
        "service": clean,
        "enabled": (enabled.stdout or enabled.stderr).strip(),
        "active": (active.stdout or active.stderr).strip(),
    }


def host_listening_ports() -> dict[str, Any]:
    """List listening TCP/UDP sockets using 'ss -tulpn' (read-only)."""
    rt = get_runtime()
    res = rt.guard.execute("ss -tulpn", reason="Inspect listening ports")
    return {
        "status": res.status,
        "output": res.stdout or res.message,
    }


def run_approved_command(command: str, reason: str) -> dict[str, Any]:
    """Execute a shell command through SafetyGuard (read-only auto-runs; writes require mode + approval).

    Args:
        command: Exact shell command to run.
        reason: Brief explanation shown to the user before approval.
    """
    rt = get_runtime()
    res = rt.guard.execute(
        command,
        reason=reason,
        allow_write=(rt.guard.mode == "remediate"),
    )
    return {
        "status": res.status,
        "risk_category": res.risk_category,
        "exit_code": res.exit_code,
        "stdout": res.stdout,
        "stderr": res.stderr,
        "message": res.message,
    }


HOST_TOOLS = [
    host_overview,
    host_firewall_status,
    host_service_status,
    host_listening_ports,
    run_approved_command,
]
