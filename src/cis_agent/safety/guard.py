"""Deterministic safety guard enforcing read-only audit default, risk classification,
syntax validation, backups, and interactive human-in-the-loop approval.

Because local LLM outputs should always be treated as untrusted regardless of
model, ALL safety enforcement lives here in deterministic Python code — never
in the prompt alone.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from dataclasses import dataclass
from typing import Callable, Literal

from cis_agent.safety.audit_log import AuditLogger
from cis_agent.safety.backup import BackupManager

Mode = Literal["audit", "plan", "remediate"]
RiskCategory = Literal[
    "read_only",
    "config_write",
    "service_control",
    "firewall_or_ssh",
    "privilege_or_pam",
    "privileged_other",
]

# Read-only binaries/prefixes allowed during audit mode without prompts
READ_ONLY_BINARIES = frozenset(
    {
        "uname",
        "lsb_release",
        "hostname",
        "date",
        "cat",
        "tac",
        "head",
        "tail",
        "grep",
        "egrep",
        "fgrep",
        "awk",
        "gawk",
        "mawk",
        "sed",
        "find",
        "stat",
        "file",
        "ls",
        "lsblk",
        "lsof",
        "id",
        "whoami",
        "groups",
        "ss",
        "ip",
        "nmcli",
        "systemctl",
        "systemd-analyze",
        "timedatectl",
        "hostnamectl",
        "loginctl",
        "journalctl",
        "sysctl",
        "modprobe",
        "modinfo",
        "lsmod",
        "mount",
        "findmnt",
        "df",
        "du",
        "free",
        "dpkg-query",
        "dpkg",
        "apt",
        "apt-cache",
        "apt-config",
        "ps",
        "useradd",
        "ufw",
        "nft",
        "sshd",
        "aa-status",
        "apparmor_status",
        "auditctl",
        "aureport",
        "ausearch",
        "test",
        "[",
        "[[",
        "echo",
        "printf",
        "wc",
        "sort",
        "uniq",
        "cut",
        "tr",
        "readlink",
        "realpath",
        "basename",
        "dirname",
        "which",
        "command",
        "type",
        "getent",
        "passwd",
        "chage",
        "gsettings",
        "crontab",
        "pwck",
        "grpck",
        "faillock",
        "xargs",
        "true",
        "false",
        "seq",
        "expr",
    }
)

# Bash keywords/builtins safe to step past when inspecting multi-line audit scripts
SAFE_BASH_KEYWORDS = frozenset(
    {
        "if",
        "then",
        "elif",
        "else",
        "fi",
        "while",
        "until",
        "for",
        "in",
        "do",
        "done",
        "case",
        "esac",
        "select",
        "local",
        "export",
        "readonly",
        "declare",
        "typeset",
        "unset",
        "return",
        "exit",
        "continue",
        "break",
        "shift",
        "!",
        "{",
        "}",
        "(",
        ")",
        "]]",
        "]",
    }
)

# Builtins whose arguments are never executed as a subcommand
SAFE_TERMINAL_BUILTINS = frozenset(
    {
        "read",
        "echo",
        "printf",
        "test",
        "[",
        "[[",
        "local",
        "export",
        "readonly",
        "declare",
        "typeset",
        "unset",
        "return",
        "exit",
        "continue",
        "break",
        "shift",
        "true",
        "false",
    }
)

# Patterns that disqualify a command from being considered read-only
WRITE_INDICATORS = re.compile(
    r"(?:>>?|\btee\b|\brm\b|\bmv\b|\bcp\b|\bchmod\b|\bchown\b|\bln\b|\bmkdir\b|"
    r"\brmdir\b|\btouch\b|\bsed\s+-i|\bsysctl\s+-w|\bsysctl\s+--system|"
    r"\bapt\s+(?:install|remove|purge|upgrade)|\bapt-get\s+(?:install|remove|purge)|"
    r"\bsystemctl\s+(?:enable|disable|mask|unmask|start|stop|restart|reload)|"
    r"\bufw\s+(?:enable|disable|allow|deny|reject|limit|reset|default|delete)|"
    r"\bnft\s+(?:add|delete|flush|insert|replace|-f)|"
    r"\bgsettings\s+(?:set|reset|reset-recursively)\b|"
    r"\busermod\b|\buseradd\b|\buserdel\b|\bpasswd\s+-[ldeu]|\bchage\s+-|"
    r"\bupdate-grub\b|\bmount\s+-o|\bumount\b|\bkill\b|\bpkill\b|\breboot\b|\bshutdown\b|"
    r"\bcrontab\s+-[er]|\bvisudo\b|\binstall\s+|\beval\b|(?<!-)\bexec\b)"
)

FIREWALL_SSH_PATTERN = re.compile(
    r"\b(ufw|nft|iptables|ip6tables|sshd|ssh_config|sshd_config|firewalld)\b"
)
PRIV_PAM_PATTERN = re.compile(
    r"(/etc/sudoers|/etc/pam\.d/|/etc/security/|/etc/shadow|/etc/passwd|/etc/gshadow|"
    r"\bsudoers\b|\bvisudo\b|\bpam_|\busermod\b|\buseradd\b|\buserdel\b|\bpasswd\b)"
)
SERVICE_PATTERN = re.compile(
    r"\bsystemctl\s+(enable|disable|mask|unmask|start|stop|restart|reload)\b"
)
CONFIG_WRITE_PATTERN = re.compile(
    r"(>>?|\btee\b|\bsed\s+-i|\bcp\b|\bmv\b|\bchmod\b|\bchown\b|\binstall\b|"
    r"\bsysctl\s+-w|\bsysctl\s+--system|\bgsettings\s+(?:set|reset|reset-recursively)\b|"
    r"\bcrontab\s+-[er]\b|/etc/)"
)
FILE_PATH_PATTERN = re.compile(r"(/(?:etc|boot|var|usr/local|root|lib/systemd)/[A-Za-z0-9._/\-]+)")
DANGEROUS_PATTERN = re.compile(
    r"(rm\s+-rf\s+/\s*$|rm\s+-rf\s+/\*|mkfs\.|dd\s+if=.*of=/dev/|:\(\)\s*\{|chmod\s+-R\s+777\s+/)"
)

_VAR_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_NULL_REDIR_RE = re.compile(
    r"(?:&>|>>?|[012]>>?)\s*/dev/null(?=$|[\s;|&)])"
    r"|(?<!\w)[012]>&[012](?=$|[\s;|&)])"
    r"|>&[012](?=$|[\s;|&)])"
)
_HERE_STRING_RE = re.compile(r"<<<")
_PROC_SUB_RE = re.compile(r"<\s*<\(")
_SAFE_SUB_READ_RE = re.compile(r"(?<![<>&])<(?![<(])")
_COMMENT_LINE_RE = re.compile(r"(?m)^[ \t]*#[^\n]*$")
_INLINE_COMMENT_RE = re.compile(r"(?<!\S)#[^\n]*$")


def _extract_cmd_substitutions(text: str) -> list[str]:
    """Extract inner commands from $(...) and backtick substitutions."""
    subs: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'":
            end = text.find("'", i + 1)
            i = n if end == -1 else end + 1
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "(":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                c = text[j]
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c == "'":
                    end = text.find("'", j + 1)
                    j = n if end == -1 else end + 1
                    continue
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                j += 1
            subs.append(text[i + 2 : j - 1] if depth == 0 else text[i + 2 :])
            i = j
            continue
        if ch == "`":
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == "`":
                    break
                j += 1
            subs.append(text[i + 1 : j])
            i = j + 1
            continue
        i += 1
    return subs


def _mask_substitutions_and_quotes(command: str) -> str:
    """Replace literal quoted text, $(...), `...`, and ${...} with clean placeholders.

    Command substitutions are inspected separately by _extract_cmd_substitutions().
    """
    out: list[str] = []
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if ch == "\\" and i + 1 < n:
            out.append(" ")
            i += 2
            continue
        if ch == "'":
            end = command.find("'", i + 1)
            out.append("''")
            if end == -1:
                break
            i = end + 1
            continue
        if ch == '"':
            out.append('""')
            i += 1
            while i < n:
                c = command[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "$" and i + 1 < n and command[i + 1] in ("(", "{"):
            opener = command[i + 1]
            closer = ")" if opener == "(" else "}"
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                cc = command[j]
                if cc == "\\" and j + 1 < n:
                    j += 2
                    continue
                if cc == "'":
                    end = command.find("'", j + 1)
                    j = n if end == -1 else end + 1
                    continue
                if cc == opener:
                    depth += 1
                elif cc == closer:
                    depth -= 1
                j += 1
            out.append(" _SUB_ ")
            i = j
            continue
        if ch == "`":
            j = i + 1
            while j < n:
                if command[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if command[j] == "`":
                    j += 1
                    break
                j += 1
            out.append(" _SUB_ ")
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _sanitize_for_inspection(command: str) -> str:
    """Strip comments, quoted literals, substitutions (inspected separately), and /dev/null redirects."""
    text = command.replace("\\\n", " ")
    text = _COMMENT_LINE_RE.sub("", text)
    masked = _mask_substitutions_and_quotes(text)
    masked = _INLINE_COMMENT_RE.sub("", masked)
    # Remove harmless here-strings, process substitutions, arithmetic (( ... )), find {}, and /dev/null / fd duplications
    masked = re.sub(r"\(\([^)]*\)\)", " true ", masked)
    masked = masked.replace("{}", "_PH_")
    masked = _HERE_STRING_RE.sub(" ", masked)
    masked = _PROC_SUB_RE.sub(" ( ", masked)
    masked = _NULL_REDIR_RE.sub(" ", masked)
    return masked


def _split_segments(sanitized: str) -> list[str]:
    """Split a sanitized shell script into simple command segments."""
    # Treat newlines, semicolons, pipes, &&, ||, braces, and subshell delimiters as separators
    raw_parts = re.split(r"\|\||&&|\||;|\n|\$\(|\(|\)|\{|\}|`", sanitized)
    return [p.strip() for p in raw_parts if p.strip()]


def _inspect_command_head(tokens: list[str]) -> RiskCategory | None:
    """Return a RiskCategory if tokens are non-read-only, or None if provably read-only."""
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in SAFE_BASH_KEYWORDS:
            idx += 1
            continue
        if _VAR_ASSIGN_RE.match(tok):
            idx += 1
            continue
        break
    if idx >= len(tokens):
        return None

    head = os.path.basename(tokens[idx])
    rest = tokens[idx + 1 :]

    # Skip harmless wrapper prefixes
    while head in ("env", "sudo", "command", "builtin", "time", "nohup"):
        if head in ("env", "sudo"):
            j = 0
            while j < len(rest) and (rest[j].startswith("-") or _VAR_ASSIGN_RE.match(rest[j])):
                j += 1
            if j >= len(rest):
                return None
            head = os.path.basename(rest[j])
            rest = rest[j + 1 :]
        elif head == "command":
            if any(flag in rest for flag in ("-v", "-V")):
                return None
            j = 0
            while j < len(rest) and rest[j].startswith("-"):
                j += 1
            if j >= len(rest):
                return None
            head = os.path.basename(rest[j])
            rest = rest[j + 1 :]
        else:
            return "privileged_other"

    if head in ("xargs",):
        j = 0
        while j < len(rest) and rest[j].startswith("-"):
            # Skip option argument for common value-taking flags
            if rest[j] in ("-I", "-n", "-P", "-d", "-E", "-s", "-L"):
                j += 2
            else:
                j += 1
        if j >= len(rest):
            # Bare 'xargs' with no command simply runs echo (trims whitespace)
            return None
        return _inspect_command_head(rest[j:])

    if head in SAFE_TERMINAL_BUILTINS:
        return None
    if head == "_SUB_":
        return None
    if head not in READ_ONLY_BINARIES:
        return "privileged_other"

    if head == "systemctl":
        sub_tokens = [t for t in rest if not t.startswith("-")]
        if sub_tokens and sub_tokens[0] not in (
            "is-enabled",
            "is-active",
            "status",
            "show",
            "list-units",
            "list-unit-files",
            "cat",
        ):
            return "service_control"
    elif head == "modprobe":
        if not any(f in rest for f in ("-n", "--dry-run", "-c", "--showconfig", "-D", "--show-depends", "--dump-modversions")):
            return "privileged_other"
    elif head == "gsettings":
        sub_tokens = [t for t in rest if not t.startswith("-")]
        if not sub_tokens or sub_tokens[0] not in ("get", "list-schemas", "list-relocatable-schemas", "list-keys", "list-children", "list-recursively", "describe", "writable", "range"):
            return "config_write"
    elif head == "crontab":
        if "-l" not in rest:
            return "config_write"
    elif head == "passwd":
        if not any(f in rest for f in ("-S", "--status", "-a")):
            return "privilege_or_pam"
    elif head == "chage":
        if not any(f in rest for f in ("-l", "--list")):
            return "privilege_or_pam"
    elif head == "dpkg":
        if rest and not any(
            f.startswith(("-l", "-s", "-L", "-S", "-p", "--list", "--status", "--get-selections", "--verify"))
            for f in rest
        ):
            return "privileged_other"
    elif head == "apt":
        sub_tokens = [t for t in rest if not t.startswith("-")]
        if not sub_tokens or sub_tokens[0] not in ("list", "search", "show", "policy"):
            return "privileged_other"
    elif head == "useradd":
        if rest != ["-D"] and rest != ["--show-defaults"]:
            return "privilege_or_pam"
    elif head == "find":
        # Allow read-only -exec / -execdir targets only (e.g., grep, ls, stat); block rm/chmod/etc.
        for k, tok in enumerate(rest):
            if tok in ("-exec", "-execdir", "-ok", "-okdir"):
                end = k + 1
                while end < len(rest) and rest[end] not in (";", "+"):
                    end += 1
                target = rest[k + 1 : end]
                if not target:
                    return "privileged_other"
                risk = _inspect_command_head(target)
                if risk is not None:
                    return risk
            elif tok in ("-delete", "-fprint", "-fprintf", "-fls"):
                return "config_write"

    return None


@dataclass
class ApprovalRequest:
    action: str
    control_id: str | None
    command: str
    risk_category: RiskCategory
    reason: str
    affected_files: list[str]
    require_double_confirm: bool = False


@dataclass
class ExecutionResult:
    status: Literal["ok", "blocked", "denied", "dry_run", "unsupported_os", "error"]
    exit_code: int | None
    stdout: str
    stderr: str
    risk_category: RiskCategory
    message: str = ""


ApprovalCallback = Callable[[ApprovalRequest], bool]


def classify_command(command: str) -> RiskCategory:
    """Deterministically classify a shell command or bash script by operational risk."""
    if DANGEROUS_PATTERN.search(command):
        return "privileged_other"

    sanitized = _sanitize_for_inspection(command)

    # Also check read-only useradd -D (prints defaults, never modifies users)
    sanitized_for_writes = re.sub(r"\buseradd\s+(?:-D|--show-defaults)(?=$|[\s;|&)])", "true", sanitized)
    if PRIV_PAM_PATTERN.search(sanitized_for_writes) and WRITE_INDICATORS.search(sanitized_for_writes):
        return "privilege_or_pam"

    if FIREWALL_SSH_PATTERN.search(sanitized_for_writes) and WRITE_INDICATORS.search(sanitized_for_writes):
        return "firewall_or_ssh"

    if SERVICE_PATTERN.search(sanitized_for_writes):
        return "service_control"

    if WRITE_INDICATORS.search(sanitized_for_writes):
        return "config_write" if CONFIG_WRITE_PATTERN.search(sanitized_for_writes) else "privileged_other"

    # Also inspect any command substitutions directly (including nested ones inside double quotes)
    for sub in _extract_cmd_substitutions(command):
        sub_risk = classify_command(sub)
        if sub_risk != "read_only":
            return sub_risk

    # Check leading binary of each pipeline / script segment
    for seg in _split_segments(sanitized):
        # Skip pure redirection/control tokens left over after stripping
        seg = _SAFE_SUB_READ_RE.sub(" ", seg).strip()
        if not seg or seg in SAFE_BASH_KEYWORDS:
            continue
        try:
            tokens = shlex.split(seg, posix=True)
        except ValueError:
            # Handle balanced-looking array lines like a_output+=("") or lines with stray quote fragments
            stripped_seg = seg.strip()
            if _VAR_ASSIGN_RE.match(stripped_seg):
                continue
            return "privileged_other"
        if not tokens:
            continue
        risk = _inspect_command_head(tokens)
        if risk is not None:
            return risk

    return "read_only"


def extract_candidate_files(command: str) -> list[str]:
    """Extract system config file paths referenced by a command for backup snapshotting."""
    found = FILE_PATH_PATTERN.findall(command)
    # Deduplicate preserving order
    seen: set[str] = set()
    out: list[str] = []
    for f in found:
        if f not in seen:
            seen.add(f)
            out.append(f)
    return out


class SafetyGuard:
    """Central gatekeeper for all host inspection and remediation commands."""

    def __init__(
        self,
        *,
        mode: Mode,
        audit_logger: AuditLogger,
        backup_manager: BackupManager,
        command_timeout_s: int = 30,
        max_output_chars: int = 3000,
        double_confirm_categories: list[str] | None = None,
        approval_cb: ApprovalCallback | None = None,
    ) -> None:
        self.mode: Mode = mode
        self.audit_logger = audit_logger
        self.backup_manager = backup_manager
        self.command_timeout_s = command_timeout_s
        self.max_output_chars = max_output_chars
        self.double_confirm_categories = set(
            double_confirm_categories or ["firewall_or_ssh", "privilege_or_pam"]
        )
        self.approval_cb = approval_cb

    def set_mode(self, mode: Mode) -> None:
        self.mode = mode
        self.audit_logger.log("mode_change", mode=mode)

    def _clip(self, text: str) -> str:
        if len(text) <= self.max_output_chars:
            return text
        return text[: self.max_output_chars] + f"\n... [truncated {len(text) - self.max_output_chars} chars]"

    def _run_syntax_checks(self, affected_files: list[str]) -> tuple[bool, str]:
        """Run non-destructive syntax verification on critical Linux configs."""
        if os.name != "posix":
            return True, ""
        checks: list[tuple[str, list[str]]] = []
        for f in affected_files:
            if f.endswith("sshd_config") or "/sshd_config.d/" in f:
                checks.append(("sshd", ["sshd", "-t"]))
            elif f == "/etc/sudoers" or "/etc/sudoers.d/" in f:
                checks.append(("visudo", ["visudo", "-cf", f]))
            elif f.endswith(".nft") or f == "/etc/nftables.conf":
                checks.append(("nft", ["nft", "-c", "-f", f]))

        messages: list[str] = []
        for name, cmd in checks:
            try:
                proc = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=10, check=False
                )
                if proc.returncode != 0:
                    return False, f"Post-check FAILED ({name}): {proc.stderr or proc.stdout}"
                messages.append(f"{name}: syntax OK")
            except (FileNotFoundError, subprocess.TimeoutExpired):
                continue
        return True, "; ".join(messages)

    def execute(
        self,
        command: str,
        *,
        control_id: str | None = None,
        reason: str = "",
        backup_files: list[str] | None = None,
        allow_write: bool = False,
        force_os_check: bool = True,
    ) -> ExecutionResult:
        risk = classify_command(command)

        if DANGEROUS_PATTERN.search(command):
            self.audit_logger.log(
                "command_blocked",
                control_id=control_id,
                mode=self.mode,
                command=command,
                risk_category=risk,
                approval="blocked_dangerous",
            )
            return ExecutionResult(
                status="blocked",
                exit_code=None,
                stdout="",
                stderr="",
                risk_category=risk,
                message="Blocked by deterministic safety filter: destructive command pattern.",
            )

        is_write = risk != "read_only"
        files = backup_files if backup_files is not None else (extract_candidate_files(command) if is_write else [])

        if is_write and self.mode == "audit":
            self.audit_logger.log(
                "command_blocked",
                control_id=control_id,
                mode=self.mode,
                command=command,
                risk_category=risk,
                approval="blocked_audit_mode",
            )
            return ExecutionResult(
                status="blocked",
                exit_code=None,
                stdout="",
                stderr="",
                risk_category=risk,
                message=(
                    f"Blocked in read-only 'audit' mode (risk={risk}). "
                    "Switch to '/mode plan' or '/mode remediate' to review or apply changes."
                ),
            )

        if is_write and (self.mode == "plan" or not allow_write):
            self.audit_logger.log(
                "command_dry_run",
                control_id=control_id,
                mode=self.mode,
                command=command,
                risk_category=risk,
                approval="dry_run",
                extra={"affected_files": files},
            )
            return ExecutionResult(
                status="dry_run",
                exit_code=0,
                stdout="",
                stderr="",
                risk_category=risk,
                message=f"DRY RUN ({risk}): would run command touching {files or ['system state']}.",
            )

        if force_os_check and os.name != "posix":
            self.audit_logger.log(
                "command_unsupported_os",
                control_id=control_id,
                mode=self.mode,
                command=command,
                risk_category=risk,
                approval="skipped_non_linux",
            )
            return ExecutionResult(
                status="unsupported_os",
                exit_code=None,
                stdout="",
                stderr="",
                risk_category=risk,
                message=(
                    "Host OS is not Linux/POSIX; skipping live execution. "
                    "Use this command on Ubuntu 26.04.1 LTS."
                ),
            )

        # Require interactive approval for any non-read-only command
        approval_state = "auto_read_only"
        if is_write:
            if self.approval_cb is None:
                self.audit_logger.log(
                    "command_denied",
                    control_id=control_id,
                    mode=self.mode,
                    command=command,
                    risk_category=risk,
                    approval="no_approval_callback",
                )
                return ExecutionResult(
                    status="denied",
                    exit_code=None,
                    stdout="",
                    stderr="",
                    risk_category=risk,
                    message="Denied: no interactive approval callback is configured.",
                )
            req = ApprovalRequest(
                action="remediate" if control_id else "command",
                control_id=control_id,
                command=command,
                risk_category=risk,
                reason=reason,
                affected_files=files,
                require_double_confirm=risk in self.double_confirm_categories,
            )
            approved = self.approval_cb(req)
            if not approved:
                self.audit_logger.log(
                    "command_denied",
                    control_id=control_id,
                    mode=self.mode,
                    command=command,
                    risk_category=risk,
                    approval="user_denied",
                )
                return ExecutionResult(
                    status="denied",
                    exit_code=None,
                    stdout="",
                    stderr="",
                    risk_category=risk,
                    message="Skipped by user.",
                )
            approval_state = "user_approved"
            if files:
                self.backup_manager.snapshot_files(
                    self.audit_logger.session_id,
                    control_id or "manual",
                    files,
                )

        # Execute command
        try:
            proc = subprocess.run(
                ["bash", "-c", command] if os.name == "posix" else command,
                shell=(os.name != "posix"),
                capture_output=True,
                text=True,
                timeout=self.command_timeout_s,
                check=False,
            )
            stdout = self._clip(proc.stdout or "")
            stderr = self._clip(proc.stderr or "")
            syntax_msg = ""
            if is_write and proc.returncode == 0 and files:
                ok, syntax_msg = self._run_syntax_checks(files)
                if not ok:
                    rb = self.backup_manager.rollback(
                        self.audit_logger.session_id,
                        control_id or "manual",
                    )
                    syntax_msg += f" | AUTO-ROLLBACK triggered: {rb.get('status')}"

            self.audit_logger.log(
                "command_executed",
                control_id=control_id,
                mode=self.mode,
                command=command,
                risk_category=risk,
                approval=approval_state,
                exit_code=proc.returncode,
                output=(stdout + "\n" + stderr).strip(),
                extra={"syntax_check": syntax_msg} if syntax_msg else None,
            )
            return ExecutionResult(
                status="ok" if proc.returncode == 0 else "error",
                exit_code=proc.returncode,
                stdout=stdout,
                stderr=stderr,
                risk_category=risk,
                message=syntax_msg,
            )
        except subprocess.TimeoutExpired:
            self.audit_logger.log(
                "command_timeout",
                control_id=control_id,
                mode=self.mode,
                command=command,
                risk_category=risk,
                approval=approval_state,
            )
            return ExecutionResult(
                status="error",
                exit_code=None,
                stdout="",
                stderr="",
                risk_category=risk,
                message=f"Command timed out after {self.command_timeout_s}s.",
            )
        except OSError as exc:
            return ExecutionResult(
                status="error",
                exit_code=None,
                stdout="",
                stderr=str(exc),
                risk_category=risk,
                message=f"Execution failed: {exc}",
            )
