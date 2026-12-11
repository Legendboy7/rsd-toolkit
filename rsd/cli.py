"""Command line interface for rsd."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Sequence

from . import __version__
from .allowlist import Allowlist
from .collect import Snapshot, collect_live
from .demo import demo_data
from .detect import analyze, counts_by_severity
from .models import Finding, Severity
from .report import findings_json, render_markdown, render_table
from .rules import RULES, RULES_BY_ID

SEVERITIES = ["info", "low", "medium", "high", "critical"]


def _snapshot(args) -> Snapshot:
    if getattr(args, "demo", False) or args.cmd == "demo":
        procs, conns = demo_data()
        return Snapshot(
            procs=procs,
            conns=conns,
            meta={
                "host": "demo-host",
                "platform": "linux (simulated)",
                "mode": "demo",
                "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
            platform="posix",
        )
    return collect_live()


def _allowlist(args) -> Allowlist:
    path = getattr(args, "allow", None)
    if not path:
        return Allowlist()
    try:
        return Allowlist.load(path)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"rsd: cannot load allowlist {path}: {exc}")


def _filtered(findings: list[Finding], minimum: str) -> list[Finding]:
    floor = Severity(minimum).rank
    return [f for f in findings if f.severity.rank >= floor]


def cmd_scan(args) -> int:
    snap = _snapshot(args)
    findings = _filtered(
        analyze(snap.procs, snap.conns, _allowlist(args), platform=snap.platform),
        args.min_severity,
    )

    if args.as_json:
        print(findings_json(findings, snap.meta))
    else:
        render_table(findings, snap.meta, color=not args.no_color)

    if args.json_out:
        Path(args.json_out).write_text(
            findings_json(findings, snap.meta), encoding="utf-8"
        )
        print(f"json written: {args.json_out}", file=sys.stderr)
    if args.md_out:
        Path(args.md_out).write_text(
            render_markdown(findings, snap.meta), encoding="utf-8"
        )
        print(f"markdown written: {args.md_out}", file=sys.stderr)

    if snap.errors and not args.as_json:
        for err in snap.errors:
            print(f"note: {err}", file=sys.stderr)

    if args.fail_on:
        floor = Severity(args.fail_on).rank
        if any(f.severity.rank >= floor for f in findings):
            return 1
    return 0


def cmd_watch(args) -> int:
    allow = _allowlist(args)
    floor = Severity(args.min_severity).rank
    seen: set[tuple] = set()
    host = None
    print(f"rsd watch: polling every {args.interval:g}s, min severity {args.min_severity}")
    print("Ctrl+C to stop.\n", flush=True)

    stream = None
    if args.jsonl:
        stream = Path(args.jsonl).open("a", encoding="utf-8")

    try:
        while True:
            snap = collect_live()
            host = snap.meta.get("host", host)
            findings = analyze(snap.procs, snap.conns, allow, platform=snap.platform)
            for f in findings:
                if f.severity.rank < floor:
                    continue
                key = (f.proc.pid, f.proc.create_time, f.rule_ids)
                if key in seen:
                    continue
                seen.add(key)
                print(
                    f"[{time.strftime('%H:%M:%S')}] {f.severity.value.upper():<8} "
                    f"{f.proc.name} (pid {f.proc.pid}) {'/'.join(f.rule_ids)} :: "
                    f"{'; '.join(f.evidence)}",
                    flush=True,
                )
                if stream:
                    stream.write(findings_json([f], snap.meta).replace("\n", " ") + "\n")
                    stream.flush()
            if len(seen) > 20000:
                seen.clear()
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print(f"\nstopped on {host or 'local host'}")
        return 0
    finally:
        if stream:
            stream.close()


def cmd_rules(args) -> int:
    if args.what == "list":
        print(f"{'ID':<8} {'WEIGHT':>6} {'CONF':<7} TITLE")
        for r in RULES:
            print(f"{r.id:<8} {r.weight:>6} {r.confidence:<7} {r.title}")
        return 0

    rule = RULES_BY_ID.get(args.id.upper())
    if not rule:
        print(f"rsd: unknown rule {args.id}", file=sys.stderr)
        return 2
    print(f"{rule.id}  {rule.title}")
    print(f"weight: {rule.weight}   confidence: {rule.confidence}   kind: {rule.kind}")
    if rule.attack:
        print(f"ATT&CK: {', '.join(rule.attack)}")
    print()
    print(rule.description)
    print()
    print("Remediation:")
    print(f"  {rule.remediation}")
    return 0


def cmd_demo(args) -> int:
    args.demo = True
    return cmd_scan(args)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rsd",
        description="Reverse-shell detection from process and connection metadata.",
    )
    p.add_argument("--version", action="version", version=f"rsd {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--demo", action="store_true", help="use the synthetic snapshot")
        sp.add_argument("--allow", help="JSON allowlist")
        sp.add_argument(
            "--min-severity", default="info", choices=SEVERITIES,
            help="hide findings below this severity (default: info)",
        )

    scan = sub.add_parser("scan", help="scan this host once")
    common(scan)
    scan.add_argument("--json", action="store_true", dest="as_json", help="print JSON")
    scan.add_argument("--json-out", help="write JSON to a file")
    scan.add_argument("--md-out", help="write a Markdown report")
    scan.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 at or above this severity")
    scan.add_argument("--no-color", action="store_true")
    scan.set_defaults(func=cmd_scan)

    watch = sub.add_parser("watch", help="poll continuously and print new findings")
    common(watch)
    watch.add_argument("--interval", type=float, default=5.0, help="seconds between scans")
    watch.add_argument("--jsonl", help="append new findings as JSON lines")
    watch.set_defaults(func=cmd_watch)

    rules = sub.add_parser("rules", help="inspect detection rules")
    rules.add_argument("what", choices=["list", "show"])
    rules.add_argument("id", nargs="?", default="RS-001")
    rules.set_defaults(func=cmd_rules)

    demo = sub.add_parser("demo", help="run the synthetic scenario")
    common(demo)
    demo.add_argument("--json", action="store_true", dest="as_json")
    demo.add_argument("--no-color", action="store_true")
    demo.add_argument("--json-out")
    demo.add_argument("--md-out")
    demo.add_argument("--fail-on", choices=SEVERITIES)
    demo.set_defaults(func=cmd_demo)

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.func is cmd_demo:
        args.demo = True
    try:
        return args.func(args)
    except RuntimeError as exc:
        print(f"rsd: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
