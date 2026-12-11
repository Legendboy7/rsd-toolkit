"""Detection engine: turn snapshots into scored findings."""

from __future__ import annotations

import os
from collections import defaultdict
from typing import Iterable, Mapping

from .allowlist import Allowlist
from .models import Conn, Finding, Proc, Severity
from .rules import Ctx, evaluate_rules

MAX_ANCESTORS = 32


def build_context(
    proc: Proc,
    procs: Mapping[int, Proc],
    conns_by_pid: Mapping[int, Iterable[Conn]],
    platform: str | None = None,
) -> Ctx:
    parent = procs.get(proc.ppid) if proc.ppid else None
    ancestors: list[Proc] = []
    seen: set[int] = set()
    cur = parent
    while cur is not None and cur.pid not in seen and len(ancestors) < MAX_ANCESTORS:
        ancestors.append(cur)
        seen.add(cur.pid)
        cur = procs.get(cur.ppid) if cur.ppid else None
    return Ctx(
        proc=proc,
        parent=parent,
        ancestors=tuple(ancestors),
        conns=tuple(conns_by_pid.get(proc.pid, ())),
        platform=platform or ("nt" if os.name == "nt" else "posix"),
    )


def analyze(
    procs: Mapping[int, Proc],
    conns: Iterable[Conn],
    allowlist: Allowlist | None = None,
    platform: str | None = None,
) -> list[Finding]:
    """Score every process and return findings ordered by risk."""
    allowlist = allowlist or Allowlist()
    by_pid: dict[int, list[Conn]] = defaultdict(list)
    for c in conns:
        by_pid[c.pid].append(c)

    findings: list[Finding] = []
    for proc in procs.values():
        if allowlist.ignores_process(proc):
            continue
        ctx = build_context(proc, procs, by_pid, platform)
        hits = [h for h in evaluate_rules(ctx) if not allowlist.ignores_hit(h)]
        if not hits:
            continue
        score = min(100, sum(h.weight for h in hits))
        findings.append(
            Finding(
                proc=proc,
                hits=hits,
                score=score,
                severity=Severity.from_score(score),
            )
        )

    findings.sort(key=lambda f: (-f.score, f.proc.pid))
    return findings


def counts_by_severity(findings: Iterable[Finding]) -> dict[str, int]:
    out = {s.value: 0 for s in Severity}
    for f in findings:
        out[f.severity.value] += 1
    return out
