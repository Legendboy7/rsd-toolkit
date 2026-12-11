"""Terminal and Markdown rendering."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from typing import Iterable, Sequence

from .detect import counts_by_severity
from .models import Finding, Severity

COLORS = {
    "critical": "\033[1;35m",
    "high": "\033[1;31m",
    "medium": "\033[1;33m",
    "low": "\033[1;36m",
    "info": "\033[2m",
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"


def color_enabled(stream=sys.stdout) -> bool:
    return stream.isatty() and os.environ.get("NO_COLOR") is None


def _c(text: str, sev: str, enabled: bool) -> str:
    return f"{COLORS.get(sev, '')}{text}{RESET}" if enabled else text


def _trunc(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "\u2026"


def render_table(
    findings: Sequence[Finding],
    meta: dict | None = None,
    stream=sys.stdout,
    color: bool | None = None,
) -> None:
    use_color = color_enabled(stream) if color is None else color
    meta = meta or {}
    when = meta.get("collected_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    host = meta.get("host", "localhost")
    print(f"{BOLD if use_color else ''}rsd scan{RESET if use_color else ''}  "
          f"{host}  {when}", file=stream)
    print(file=stream)

    if not findings:
        print("No indicators found.", file=stream)
        return

    header = (f"{'SEVERITY':<9} {'SCORE':>5}  {'PID':>7}  {'PROCESS':<18} "
              f"{'USER':<14} {'RULES':<30} EVIDENCE")
    print(header, file=stream)
    print("-" * min(len(header), 130), file=stream)
    for f in findings:
        sev = f.severity.value
        proc = _trunc(f.proc.name, 18)
        user = _trunc(f.proc.username or "-", 14)
        rules = ", ".join(f.rule_ids)
        evidence = _trunc("; ".join(f.evidence), 44)
        print(
            f"{_c(f'{sev.upper():<9}', sev, use_color)} "
            f"{f.score:>5}  {f.proc.pid:>7}  {proc:<18} {user:<14} {rules:<30} {evidence}",
            file=stream,
        )

    counts = counts_by_severity(findings)
    summary = "  ".join(
        f"{k}:{v}" for k, v in counts.items() if v
    )
    print(file=stream)
    print(f"{summary}  ({len(findings)} process findings)", file=stream)


def findings_json(
    findings: Sequence[Finding], meta: dict | None = None
) -> str:
    payload = {
        "tool": "rsd",
        "version": "0.1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "meta": meta or {},
        "summary": counts_by_severity(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


def render_markdown(findings: Sequence[Finding], meta: dict | None = None) -> str:
    meta = meta or {}
    counts = counts_by_severity(findings)
    lines: list[str] = []
    lines.append("# Reverse Shell Detection Report")
    lines.append("")
    lines.append(f"- **Host:** {meta.get('host', 'unknown')}")
    lines.append(f"- **Collected:** {meta.get('collected_at', 'unknown')}")
    lines.append(f"- **Platform:** {meta.get('platform', 'unknown')}")
    lines.append(f"- **Mode:** {meta.get('mode', 'unknown')}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | --- |")
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {sev} | {counts.get(sev, 0)} |")
    lines.append("")

    if not findings:
        lines.append("No indicators were found in this snapshot.")
        return "\n".join(lines) + "\n"

    lines.append("## Findings")
    lines.append("")
    for f in findings:
        lines.append(f"### {f.severity.value.upper()} - {f.proc.name} (pid {f.proc.pid})")
        lines.append("")
        lines.append(f"- **Title:** {f.title}")
        lines.append(f"- **Score:** {f.score}/100")
        lines.append(f"- **Confidence:** {f.confidence}")
        lines.append(f"- **User:** {f.proc.username or 'unknown'}")
        lines.append(f"- **Executable:** `{f.proc.exe}`")
        lines.append(f"- **Command:** `{' '.join(f.proc.cmdline)[:300]}`")
        lines.append(f"- **Rules:** {', '.join(f.rule_ids)}")
        lines.append("")
        lines.append("**Evidence**")
        for e in f.evidence:
            lines.append(f"- {e}")
        lines.append("")
        for h in f.hits:
            lines.append(f"**{h.rule_id} - {h.title}** (weight {h.weight}, {h.confidence})")
            lines.append("")
            lines.append(h.explanation)
            lines.append("")
            lines.append(f"*Remediation:* {h.remediation}")
            if h.attack:
                lines.append(f"*ATT&CK:* {', '.join(h.attack)}")
            lines.append("")

    lines.append("## Method and limitations")
    lines.append("")
    lines.append(
        "Findings come from process metadata and the host connection table; "
        "no packet capture was inspected. A port or parent alone is not proof "
        "of compromise. High scores require corroboration from the command "
        "line, socket ownership, and credential or file evidence on the host."
    )
    lines.append("")
    return "\n".join(lines)
