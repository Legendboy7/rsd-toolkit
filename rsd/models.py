"""Core data models for the reverse-shell detection toolkit."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @classmethod
    def from_score(cls, score: int) -> "Severity":
        if score >= 75:
            return cls.CRITICAL
        if score >= 50:
            return cls.HIGH
        if score >= 30:
            return cls.MEDIUM
        if score >= 15:
            return cls.LOW
        return cls.INFO


_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class Proc:
    """A process snapshot. Immutable so rules cannot mutate evidence."""

    pid: int
    ppid: int = 0
    name: str = ""
    exe: str = ""
    cmdline: tuple[str, ...] = ()
    username: str = ""
    create_time: float = 0.0
    cwd: str = ""
    tty: str = ""
    socket_stdio: bool = False
    stdio_sockets: tuple[int, ...] = ()
    source: str = "live"

    @property
    def cmd(self) -> str:
        return " ".join(self.cmdline)

    @property
    def base(self) -> str:
        return self.name.lower().rstrip(".")

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "ppid": self.ppid,
            "name": self.name,
            "exe": self.exe,
            "cmdline": list(self.cmdline),
            "username": self.username,
            "tty": self.tty,
            "socket_stdio": self.socket_stdio,
        }


@dataclass(frozen=True)
class Conn:
    """An inet connection attributed to a pid."""

    pid: int
    laddr: str = ""
    lport: int = 0
    raddr: str = ""
    rport: int = 0
    status: str = ""
    family: str = "inet"

    @property
    def established(self) -> bool:
        return self.status.upper() in {"ESTABLISHED", "ESTAB", "SYN_SENT"}

    @property
    def remote(self) -> str:
        return f"{self.raddr}:{self.rport}" if self.raddr else ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "local": f"{self.laddr}:{self.lport}",
            "remote": self.remote,
            "status": self.status,
            "family": self.family,
        }


@dataclass(frozen=True)
class Hit:
    """One rule match against one process."""

    rule_id: str
    title: str
    weight: int
    confidence: str
    evidence: tuple[str, ...]
    explanation: str
    remediation: str
    attack: tuple[str, ...] = ()
    remote: str = ""
    kind: str = "host"  # host | network


@dataclass
class Finding:
    """Aggregated risk for a single process."""

    proc: Proc
    hits: list[Hit] = field(default_factory=list)
    score: int = 0
    severity: Severity = Severity.INFO

    @property
    def rule_ids(self) -> tuple[str, ...]:
        return tuple(h.rule_id for h in self.hits)

    @property
    def confidence(self) -> str:
        if any(h.confidence == "high" for h in self.hits):
            return "high"
        if len(self.hits) >= 2:
            return "medium"
        return "low"

    @property
    def evidence(self) -> tuple[str, ...]:
        out: list[str] = []
        for h in self.hits:
            out.extend(h.evidence)
        return tuple(out)

    @property
    def title(self) -> str:
        if not self.hits:
            return "No indicators"
        top = max(self.hits, key=lambda h: h.weight)
        return top.title

    @property
    def remediation(self) -> str:
        if not self.hits:
            return ""
        top = max(self.hits, key=lambda h: h.weight)
        return top.remediation

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.proc.pid,
            "ppid": self.proc.ppid,
            "process": self.proc.name,
            "exe": self.proc.exe,
            "cmdline": list(self.proc.cmdline),
            "user": self.proc.username,
            "score": self.score,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "title": self.title,
            "rules": [
                {
                    "id": h.rule_id,
                    "title": h.title,
                    "weight": h.weight,
                    "confidence": h.confidence,
                    "evidence": list(h.evidence),
                    "explanation": h.explanation,
                    "remediation": h.remediation,
                    "attack": list(h.attack),
                }
                for h in self.hits
            ],
        }
