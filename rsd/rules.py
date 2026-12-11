"""Detection rules for reverse shells and shell-based egress.

Each rule is a small, testable predicate over a process snapshot, its
ancestry, and its network connections. Rules never touch the network or the
target process; they only read metadata collected by :mod:`rsd.collect`.

Weights are additive and capped at 100 per process. A single strong signal
should be actionable; weak signals need corroboration.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from typing import Callable, Optional

from .models import Conn, Hit, Proc

SHELLS = {
    "bash", "sh", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "ash",
    "busybox", "cmd.exe", "cmd", "powershell", "powershell.exe", "pwsh",
    "pwsh.exe", "wsl.exe", "bash.exe", "sh.exe",
}

INTERPRETERS = {
    "python", "python3", "python.exe", "py.exe", "perl", "perl.exe", "ruby",
    "ruby.exe", "php", "php.exe", "node", "node.exe", "java", "javaw.exe",
    "lua", "lua.exe", "nc", "ncat", "netcat", "socat", "busybox",
}

NETWORK_PARENTS = {
    "nginx", "httpd", "apache2", "apache", "php-fpm", "php-fpm7.4", "php-fpm8.1",
    "tomcat", "java", "javaw.exe", "node", "node.exe", "ruby", "gunicorn",
    "uwsgi", "w3wp.exe", "lighttpd", "caddy", "python3", "python",
}

OFFICE_BROWSER = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
    "msedge.exe", "chrome.exe", "firefox.exe", "acrord32.exe",
    "foxitreader.exe", "code.exe", "notepad.exe",
}

KERNEL_NAMES = {
    "kworker", "ksoftirqd", "migration", "rcu_sched", "rcu_gp", "kauditd",
    "kthreadd", "kswapd", "jbd2",
}

SSH_ANCESTORS = {"sshd", "sshd-session", "tmux", "tmux: server",
                 "screen", "code", "code-server", "sshd:"}

# RFC 5737 documentation ranges are "private" to ipaddress but stand in for
# public addresses in synthetic snapshots.
DEMO_PUBLIC = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

COMMON_PORTS = {80, 443, 22, 53, 123, 25, 587, 993, 995, 8080, 8443, 3389,
                5432, 3306, 6379, 27017, 389, 636, 88, 445, 139, 1194, 51820}

REVERSE_PORTS = {4444, 4445, 1337, 31337, 5555, 9001, 1234, 4443, 6666, 7777}

TEMP_MARKERS = ("\\temp\\", "/tmp/", "/var/tmp/", "/dev/shm/", "\\appdata\\local\\temp\\")

MARKERS: list[tuple[str, re.Pattern[str]]] = [
    ("bash /dev/tcp redirection", re.compile(r"/dev/(tcp|udp)/", re.I)),
    ("netcat -e execution", re.compile(r"\b(nc|ncat|netcat)\b[^\n]*\s-e\s", re.I)),
    ("socat EXEC", re.compile(r"\bsocat\b[^\n]*\bEXEC:", re.I)),
    ("python socket/dup2", re.compile(r"\bpython[0-9.]*\b[^\n]*\b(socket|dup2)\b", re.I)),
    ("perl socket", re.compile(r"\bperl\b[^\n]*\b(IO::Socket|Socket)\b", re.I)),
    ("php socket client", re.compile(r"\bphp\b[^\n]*\b(fsockopen|stream_socket_client)\b", re.I)),
    ("ruby TCPSocket", re.compile(r"\bruby\b[^\n]*\bTCPSocket\b", re.I)),
    ("powershell TCPClient", re.compile(r"(Net\.Sockets\.TCPClient|IO\.MemoryStream|Net\.WebClient)", re.I)),
    ("certutil download", re.compile(r"certutil(\.exe)?\b[^\n]*-urlcache", re.I)),
    ("bitsadmin transfer", re.compile(r"bitsadmin(\.exe)?\b[^\n]*\/transfer", re.I)),
    ("mshta remote script", re.compile(r"mshta(\.exe)?\b[^\n]*https?://", re.I)),
    ("wmic remote process create", re.compile(r"wmic\s+process\s+call\s+create", re.I)),
    ("mkfifo shell pipe", re.compile(r"mkfifo\b[^\n]*\|\s*(nc|ncat|socat)", re.I)),
    ("powershell execution-policy bypass", re.compile(r"-ExecutionPolicy\s+Bypass", re.I)),
]

ENCODED_PS = re.compile(
    r"-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}|FromBase64String", re.I
)


@dataclass(frozen=True)
class Ctx:
    proc: Proc
    parent: Optional[Proc]
    ancestors: tuple[Proc, ...]
    conns: tuple[Conn, ...]
    platform: str

    @property
    def cmd(self) -> str:
        return self.proc.cmd

    @property
    def is_shell(self) -> bool:
        return self.proc.base in SHELLS

    @property
    def is_interpreter(self) -> bool:
        return self.proc.base in INTERPRETERS

    @property
    def is_shell_like(self) -> bool:
        return self.is_shell or self.is_interpreter

    def ancestor_names(self) -> set[str]:
        return {p.base for p in self.ancestors}

    def established(self) -> tuple[Conn, ...]:
        return tuple(c for c in self.conns if c.established and c.raddr)


RuleFn = Callable[[Ctx], Optional[Hit]]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    weight: int
    confidence: str
    description: str
    remediation: str
    fn: RuleFn
    attack: tuple[str, ...] = ()
    kind: str = "host"


def _public(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if any(ip in net for net in DEMO_PUBLIC):
        return True
    return not (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved)


def rs001_socket_stdio(ctx: Ctx) -> Optional[Hit]:
    """Shell with stdin/stdout/stderr bound to a socket."""
    if not ctx.proc.socket_stdio or not ctx.is_shell:
        return None
    if ctx.proc.tty.startswith(("pts", "tty")):
        return None  # normal interactive login
    if ctx.ancestor_names() & SSH_ANCESTORS:
        return None  # sshd -> shell is expected
    if ctx.platform == "nt":
        return None  # Windows has no /proc fd evidence
    fds = ", ".join(str(fd) for fd in ctx.proc.stdio_sockets) or "0,1,2"
    return Hit(
        rule_id="RS-001",
        title="Shell has a network socket on standard I/O",
        weight=55,
        confidence="high",
        evidence=(f"fd {fds} -> socket", f"tty={ctx.proc.tty or 'none'}"),
        explanation=(
            "A shell whose stdin/stdout/stderr are sockets is the defining "
            "property of a reverse or bind shell. Interactive SSH sessions "
            "are excluded by tty and sshd ancestry."
        ),
        remediation=(
            "Isolate the host, capture process and connection evidence, "
            "identify the parent service, then rebuild from a known-good image."
        ),
        attack=("T1059", "T1071"),
    )


def rs002_service_shell(ctx: Ctx) -> Optional[Hit]:
    """Shell or interpreter spawned by a network-facing service."""
    if not ctx.parent or not ctx.is_shell_like:
        return None
    if ctx.parent.base not in NETWORK_PARENTS:
        return None
    return Hit(
        rule_id="RS-002",
        title="Network service spawned a shell or interpreter",
        weight=30,
        confidence="high",
        evidence=(f"parent={ctx.parent.name} (pid {ctx.parent.pid})",
                  f"child={ctx.proc.name}"),
        explanation=(
            "Web and application servers should not spawn command interpreters. "
            "This is the classic signature of a web-shell or RCE exploit."
        ),
        remediation=(
            "Treat the web service as compromised. Review its logs for the "
            "request that spawned the child, patch the vulnerable component, "
            "and rotate credentials the service could read."
        ),
        attack=("T1059", "T1190"),
    )


def rs003_interactive_no_tty(ctx: Ctx) -> Optional[Hit]:
    """POSIX shell started interactively without a terminal."""
    if ctx.platform == "nt" or not ctx.is_shell:
        return None
    if ctx.proc.tty:
        return None
    if not any(a in {"-i", "-il", "-is"} for a in ctx.proc.cmdline):
        return None
    if ctx.ancestor_names() & SSH_ANCESTORS:
        return None
    return Hit(
        rule_id="RS-003",
        title="Interactive shell without a terminal",
        weight=20,
        confidence="medium",
        evidence=("-i flag present", "tty=none"),
        explanation=(
            "`bash -i` is normally attached to a terminal. Without one, the "
            "shell is likely driven over a pipe or socket."
        ),
        remediation="Inspect the parent process and any socket the shell owns.",
        attack=("T1059.004",),
    )


def rs004_markers(ctx: Ctx) -> Optional[Hit]:
    """Known reverse-shell one-liner markers in the command line."""
    if not ctx.cmd:
        return None
    for label, rx in MARKERS:
        m = rx.search(ctx.cmd)
        if m:
            snippet = m.group(0)[:120]
            return Hit(
                rule_id="RS-004",
                title="Reverse-shell command pattern",
                weight=25,
                confidence="high",
                evidence=(f"{label}: {snippet}",),
                explanation=(
                    "The command line matches a known shell-egress construct. "
                    "Context decides intent: administrators also use netcat and "
                    "socat, so correlate with the parent and destination."
                ),
                remediation=(
                    "Confirm the operator and purpose. If unapproved, kill the "
                    "process, block the destination, and check for follow-on "
                    "activity under the same parent."
                ),
                attack=("T1059", "T1071.001"),
            )
    return None


def rs005_suspicious_egress(ctx: Ctx) -> Optional[Hit]:
    """Shell-like process holding an outbound session to an uncommon port."""
    if not ctx.is_shell_like:
        return None
    for c in ctx.established():
        if not _public(c.raddr):
            continue
        if c.rport in COMMON_PORTS:
            continue
        weight = 30 if c.rport in REVERSE_PORTS else 15
        note = "common reverse-shell port" if c.rport in REVERSE_PORTS else "uncommon destination port"
        return Hit(
            rule_id="RS-005",
            title="Shell process with outbound session on an uncommon port",
            weight=weight,
            confidence="medium" if weight == 15 else "high",
            evidence=(f"-> {c.raddr}:{c.rport} {c.status}", note),
            explanation=(
                "Interpreters and shells rarely hold direct outbound sessions "
                "to arbitrary ports. The port alone is weak evidence; the "
                "process identity makes it useful."
            ),
            remediation=(
                "Validate the destination reputation and the business purpose. "
                "Block egress to the endpoint if it is not sanctioned."
            ),
            attack=("T1571", "T1071"),
            remote=c.raddr,
            kind="network",
        )
    return None


def rs006_listener(ctx: Ctx) -> Optional[Hit]:
    """Netcat or socat configured to listen and execute."""
    if not ctx.cmd:
        return None
    low = ctx.cmd.lower()
    if not re.search(r"\b(nc|ncat|netcat|socat)\b", low):
        return None
    listens = re.search(r"(?:^|\s)-[a-z]*l[a-z]*(?:\s|$)|--listen\b|tcp-listen", low)
    executes = re.search(r"\s-e\s|exec:|--exec", low)
    if listens and executes:
        return Hit(
            rule_id="RS-006",
            title="Listener configured to execute a program",
            weight=25,
            confidence="high",
            evidence=(ctx.cmd[:160],),
            explanation=(
                "A listening socket that executes a shell is a bind shell. "
                "Legitimate use exists in labs and some admin tooling."
            ),
            remediation="Kill the listener and review how it was launched.",
            attack=("T1200", "T1059"),
        )
    return None


def rs007_masquerade(ctx: Ctx) -> Optional[Hit]:
    """Process name does not match the executable on disk."""
    if not ctx.proc.exe:
        return None
    exe_base = os.path.basename(ctx.proc.exe.replace("\\", "/")).lower()
    name = ctx.proc.base
    if name in KERNEL_NAMES and name not in exe_base:
        return Hit(
            rule_id="RS-007",
            title="Process masquerading as a kernel thread",
            weight=20,
            confidence="medium",
            evidence=(f"name={ctx.proc.name}", f"exe={ctx.proc.exe}"),
            explanation=(
                "Kernel threads have no user-mode executable. A userspace "
                "process using their name is hiding in plain sight."
            ),
            remediation="Dump the binary for analysis and treat the host as suspect.",
            attack=("T1036.004",),
        )
    if ctx.is_shell and exe_base and not exe_base.startswith(name.split(".")[0]):
        return Hit(
            rule_id="RS-007",
            title="Shell name does not match its executable",
            weight=20,
            confidence="medium",
            evidence=(f"name={ctx.proc.name}", f"exe={ctx.proc.exe}"),
            explanation=(
                "The process advertises a shell but runs a different binary, "
                "a common way to survive casual `ps` review."
            ),
            remediation="Hash and analyze the executable; check its launch parent.",
            attack=("T1036.005",),
        )
    return None


def rs008_encoded_powershell(ctx: Ctx) -> Optional[Hit]:
    """Encoded PowerShell, the most common Windows stager form."""
    if ctx.proc.base not in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}:
        return None
    m = ENCODED_PS.search(ctx.cmd)
    if not m:
        return None
    return Hit(
        rule_id="RS-008",
        title="Encoded PowerShell command",
        weight=30,
        confidence="high",
        evidence=(f"matched: {m.group(0)[:80]}",),
        explanation=(
            "Base64-encoded commands hide intent from logs and reviewers. "
            "Some installers use them, so confirm the parent and the decoded "
            "content before declaring compromise."
        ),
        remediation=(
            "Decode the blob in an isolated shell, block the remote endpoint, "
            "and review PowerShell 4104 script-block logs."
        ),
        attack=("T1059.001", "T1027"),
    )


def rs009_office_shell(ctx: Ctx) -> Optional[Hit]:
    """Office, browser, or PDF reader spawning a shell."""
    if not ctx.parent or not ctx.is_shell_like:
        return None
    if ctx.parent.base not in OFFICE_BROWSER:
        return None
    return Hit(
        rule_id="RS-009",
        title="Document or browser process spawned a shell",
        weight=30,
        confidence="high",
        evidence=(f"parent={ctx.parent.name}", f"child={ctx.proc.name}"),
        explanation=(
            "A word processor, browser, or PDF reader has no reason to start "
            "a command interpreter. This is a strong phishing or exploit signal."
        ),
        remediation=(
            "Kill the child, preserve the parent document or URL, and check "
            "for child processes and persistence created at the same time."
        ),
        attack=("T1204.002", "T1059"),
    )


def rs010_temp_shell(ctx: Ctx) -> Optional[Hit]:
    """Shell-like process running from a temp directory."""
    if not ctx.proc.exe or not ctx.is_shell_like:
        return None
    low = ctx.proc.exe.lower().replace("/", "\\")
    if not any(m.replace("/", "\\") in low for m in TEMP_MARKERS):
        return None
    return Hit(
        rule_id="RS-010",
        title="Interpreter running from a temporary directory",
        weight=15,
        confidence="medium",
        evidence=(f"exe={ctx.proc.exe}",),
        explanation=(
            "Interpreters are normally installed in a stable location. "
            "Execution from temp is common for droppers and stagers."
        ),
        remediation="Hash the binary, identify the dropper, and clean the directory.",
        attack=("T1059", "T1036"),
    )


RULES: tuple[Rule, ...] = (
    Rule("RS-001", "Shell has a network socket on standard I/O", 55, "high",
         "A shell with socket-backed stdio is the defining reverse-shell property.",
         "Isolate the host and capture evidence.", rs001_socket_stdio, ("T1059", "T1071")),
    Rule("RS-002", "Network service spawned a shell or interpreter", 30, "high",
         "Web/app servers should not spawn interpreters.",
         "Treat the service as compromised.", rs002_service_shell, ("T1059", "T1190")),
    Rule("RS-003", "Interactive shell without a terminal", 20, "medium",
         "`-i` with no tty suggests a pipe or socket driver.",
         "Inspect the parent and socket owner.", rs003_interactive_no_tty, ("T1059.004",)),
    Rule("RS-004", "Reverse-shell command pattern", 25, "high",
         "Command line matches a known shell-egress construct.",
         "Confirm operator intent or kill and block.", rs004_markers, ("T1059", "T1071.001")),
    Rule("RS-005", "Shell with outbound session on an uncommon port", 15, "medium",
         "Shell-like process holding an unusual outbound session.",
         "Validate destination and block if unsanctioned.", rs005_suspicious_egress,
         ("T1571", "T1071"), "network"),
    Rule("RS-006", "Listener configured to execute a program", 25, "high",
         "Netcat/socat listen plus execute is a bind shell.",
         "Kill the listener and review its launch.", rs006_listener, ("T1200", "T1059")),
    Rule("RS-007", "Process name does not match its executable", 20, "medium",
         "Masquerading as a kernel thread or another shell.",
         "Hash and analyze the binary.", rs007_masquerade, ("T1036",)),
    Rule("RS-008", "Encoded PowerShell command", 30, "high",
         "Base64-encoded PowerShell hides intent.",
         "Decode, block, and check 4104 logs.", rs008_encoded_powershell,
         ("T1059.001", "T1027")),
    Rule("RS-009", "Document or browser process spawned a shell", 30, "high",
         "Office/browser spawning an interpreter is a phishing signal.",
         "Kill the child and preserve the lure.", rs009_office_shell,
         ("T1204.002", "T1059")),
    Rule("RS-010", "Interpreter running from a temporary directory", 15, "medium",
         "Execution from temp is typical of droppers and stagers.",
         "Hash the binary and find the dropper.", rs010_temp_shell, ("T1059", "T1036")),
)

RULES_BY_ID = {r.id: r for r in RULES}


def evaluate_rules(ctx: Ctx) -> list[Hit]:
    hits: list[Hit] = []
    for rule in RULES:
        try:
            hit = rule.fn(ctx)
        except Exception:  # a broken rule must never kill the scan
            continue
        if hit:
            hits.append(hit)
    return hits
