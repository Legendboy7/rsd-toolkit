# rsd — Reverse Shell Detection Toolkit

Detect reverse shells, bind shells, and shell-based egress from **process and
connection metadata** — then study how the vulnerable C++ code that enables
them is built and fixed.

This is the automated version of the manual workflow in
`Reverse-Shell-Network-DetectionStudy`: capture the connection tuple, correlate
it with the process on the endpoint, decide whether it merits review, and write
the finding down.

```
                    ┌──────────────────────────────┐
  process table ───▶│ collect.py  (psutil / /proc) │
  connection table ─▶│  Proc + Conn snapshots       │
                    └──────────────┬───────────────┘
                                   ▼
                    ┌──────────────────────────────┐
                    │ rules.py  10 detections      │
                    │ detect.py scoring + allowlist│
                    └──────────────┬───────────────┘
                                   ▼
             ┌───────────┬─────────┴────────┬────────────┐
             ▼           ▼                  ▼            ▼
          table        JSON            Markdown      watch mode
```

## Quickstart

```powershell
cd C:\Users\Beast\Projects\rsd-toolkit
python -m pip install psutil
python -m rsd demo            # synthetic scenario, no host access needed
python -m rsd scan            # this machine
python -m rsd watch --interval 5
```

Install as a command:

```powershell
python -m pip install -e .
rsd demo
```

**New here? Follow the full step-by-step guide: [`docs/USAGE.md`](docs/USAGE.md).**

## Commands

| Command | Purpose |
| --- | --- |
| `rsd demo` | Run the deterministic synthetic scenario |
| `rsd scan` | One snapshot of this host |
| `rsd scan --json` / `--json-out f.json` / `--md-out report.md` | Machine and human output |
| `rsd scan --fail-on high` | Exit 1 for CI or a cron alert |
| `rsd watch --interval 5 --jsonl alerts.jsonl` | Poll and print only new findings |
| `rsd rules list` / `rsd rules show RS-001` | Inspect every detection |
| `rsd scan --allow allowlist.json` | Suppress known-good processes |
| `rsd scan --min-severity medium` | Drop low-confidence noise |

Exit codes: `0` clean or below threshold, `1` threshold met, `2` error.

## Detections

Scores are additive per process and capped at 100. Severity bands: 15 low,
30 medium, 50 high, 75 critical.

| ID | Signal | Weight | Confidence |
| --- | --- | --- | --- |
| RS-001 | Shell has socket stdio (`fd 0/1/2 -> socket`, no tty, no sshd ancestor) | 55 | high |
| RS-002 | Web/app server spawned a shell or interpreter | 30 | high |
| RS-003 | `bash -i` with no terminal | 20 | medium |
| RS-004 | Known one-liner (`/dev/tcp`, `nc -e`, `socat EXEC`, python socket, PowerShell TCPClient, certutil…) | 25 | high |
| RS-005 | Shell holds an outbound session to an uncommon public port (4444 family scores higher) | 15–30 | medium/high |
| RS-006 | `nc`/`socat` listening with execute | 25 | high |
| RS-007 | Process name does not match its executable (kernel-thread masquerade) | 20 | medium |
| RS-008 | Encoded PowerShell (`-enc` + ≥40 base64 chars) | 30 | high |
| RS-009 | Office/browser/PDF reader spawned a shell | 30 | high |
| RS-010 | Interpreter running from a temp directory | 15 | medium |

RS-001 is the strongest single host signal and the one most tools miss. It is
suppressed for shells that have a `pts/*` tty or an `sshd` ancestor, which is
what a normal SSH login looks like.

## Why a shell with socket stdio is decisive

A reverse shell is not defined by the port or the tool; it is defined by the
shell's file descriptors. On Linux, `readlink /proc/<pid>/fd/0` returning
`socket:[12345]` means the shell's input is a network socket. `rsd` reads that
directly. On Windows the equivalent evidence is a shell process holding an
`ESTABLISHED` connection plus a suspicious parent, which RS-002/RS-005 cover.

## Allowlist

`allowlist.example.json`:

```json
{
  "process_names": ["sshd", "code"],
  "paths": ["C:\\Program Files\\Git\\usr\\bin\\bash.exe"],
  "pids": [],
  "rule_ids": ["RS-005"],
  "remote_cidrs": ["10.0.0.0/8", "192.168.0.0/16"]
}
```

- `process_names`, `paths`, `pids` — suppress the whole process.
- `rule_ids`, `remote_cidrs` — suppress individual hits, keeping the rest.

Never allowlist a bare shell name. Allowlist the exact binary path and explain
why in the change ticket.

## Detection content (SIEM / NDR)

| File | Use |
| --- | --- |
| `detections/sigma/*.yml` | Convert to Splunk, Sentinel, Elastic |
| `detections/suricata/reverse_shell.rules` | Plaintext banner detection |
| `detections/splunk/reverse_shell.spl` | Saved searches |
| `detections/sentinel/reverse_shell.kql` | Advanced hunting |

Suricata cannot see inside TLS or SSH. That is why host metadata and central
process logs exist. See `detections/README.md`.

## C++ vulnerability lab

`cpp-lab/` contains five deliberately vulnerable samples and their hardened
twins, built with MSVC + AddressSanitizer:

```powershell
cd cpp-lab
.\build.ps1 -Run
```

| Sample | Bug | CWE |
| --- | --- | --- |
| 01 | `strcpy` into a 16-byte buffer | CWE-121 |
| 02 | pointer used after `delete` | CWE-416 |
| 03 | `width * height` overflow → short allocation | CWE-190 |
| 04 | user input as format string | CWE-134 |
| 05 | `i <= 5` on a 5-element array | CWE-193 |

Read `cpp-lab/STUDY.md` for the root cause, how the sanitizer reports it, the
secure pattern, and how the bug becomes a reverse shell that `rsd` detects.

> The samples are intentionally unsafe. Build and run them only on your own
> machine. They contain no exploit payloads and no network code.

## Limitations (read this)

- **Metadata only.** `rsd` does not capture or parse packets. Unusual ports are
  weak evidence; a clean scan is not proof of a clean host.
- **Windows fd evidence is missing.** RS-001 is Linux-only; Windows leans on
  parent/child and command-line rules, which are easier to evade.
- **Privileges.** The full connection table needs root/Administrator on some
  platforms. Without it, results are partial and `rsd` says so on stderr.
- **Short-lived shells.** A one-second shell can appear between polls. Use EDR
  process events or `watch --interval 1` for better coverage.
- **Container and WSL boundaries.** Processes in another namespace may not be
  visible from the host.
- **No auto-response.** It reports; it does not kill or isolate. That is a
  deliberate decision, not a missing feature.

## Repository layout

```
rsd-toolkit/
├── rsd/                 # detector package
│   ├── models.py        # Proc, Conn, Hit, Finding
│   ├── collect.py       # psutil + /proc collection
│   ├── rules.py         # 10 detections
│   ├── detect.py        # ancestry, scoring, allowlist
│   ├── report.py        # table, JSON, Markdown
│   └── cli.py           # scan, watch, rules, demo
├── tests/               # 20 unit tests
├── detections/          # Sigma, Suricata, SPL, KQL
├── cpp-lab/             # vulnerable + hardened C++ samples
├── docs/USAGE.md        # step-by-step guide
└── samples/             # allowlist example, demo output
```

## Tests

```powershell
python -m unittest discover -s tests -v
```

20 tests. The demo output is the contract: five findings, same severities, and
the two benign processes stay excluded.

## Roadmap

- Beacon scoring from repeated watch samples (interval variance, byte ratio).
- eBPF collector for short-lived processes on Linux.
- Zeek/Suricata JSON import so `rsd` can score flows without host access.
- Windows ETW process provider for RS-001 parity.

## Ethics

Use this on hosts you own or are authorized to monitor. Detection guidance is
defensive; the C++ samples exist to teach secure coding, not exploitation. If
you find a real reverse shell, preserve evidence before you kill the process.
