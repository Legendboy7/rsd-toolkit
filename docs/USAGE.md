# rsd - Step-by-Step Usage Guide

This guide walks you from a fresh checkout to a running scan, a tuned allowlist,
continuous monitoring, and the C++ study lab. Every command is copy-paste ready
for Windows PowerShell; Linux/macOS equivalents are given where they differ.

- Project root: `C:\Users\Beast\Projects\rsd-toolkit`
- Package: `rsd` (Python 3.10+)
- Time to first result: about 2 minutes

---

## Step 0 - Prerequisites

| Requirement | Why | Check |
| --- | --- | --- |
| Python 3.10+ | Runs the detector | `python --version` |
| `psutil` | Live process/connection collection | `python -c "import psutil; print(psutil.__version__)"` |
| MSVC 2019+ or GCC/Clang | Only for `cpp-lab/` | `cl` or `g++ --version` |
| Sigma CLI (optional) | Convert Sigma rules to your SIEM | `sigma --version` |

If `psutil` is missing:

```powershell
python -m pip install psutil
```

`psutil` is only needed for live scans. `rsd demo` runs with the standard
library alone.

---

## Step 1 - Open the project

```powershell
cd C:\Users\Beast\Projects\rsd-toolkit
```

Two ways to run the tool:

```powershell
python -m rsd <command>        # no install needed
```

or install it once so `rsd` becomes a command:

```powershell
python -m pip install -e .
rsd <command>
```

The rest of this guide uses `python -m rsd` because it always works from the
project folder.

---

## Step 2 - Run the demo first

Always start here. The demo uses a fixed synthetic snapshot, so you can learn
the output without touching your machine and without needing `psutil`.

```powershell
python -m rsd demo
```

Expected output:

```
rsd scan  demo-host  2026-12-11T01:50:46Z

SEVERITY  SCORE      PID  PROCESS            USER           RULES                          EVIDENCE
---------------------------------------------------------------------------------------------------
CRITICAL    100     4242  bash               www-data       RS-001, RS-002, RS-003, RS-005 fd 0, 1, 2 -> socket; ...
CRITICAL     85     4243  python3            www-data       RS-002, RS-004, RS-005         parent=nginx (pid 4000); ...
HIGH         60     7100  powershell.exe     CORP\muzammil  RS-008, RS-009                 matched: -enc SQBFAFgA...
HIGH         50     8100  nc                 root           RS-004, RS-006                 netcat -e execution: ...
LOW          20     9100  kworker            root           RS-007                         name=kworker; exe=/tmp/.x/sh

low:1  high:2  critical:2  (5 process findings)
```

The demo contains five deliberately bad processes and two benign ones. The
benign SSH login (`bash` with a `pts` tty under `sshd`) and the local dev
server talking to `127.0.0.1` must NOT appear. If they ever do, a rule has
regressed - run the tests (Step 12).

### How to read one row

| Column | Meaning |
| --- | --- |
| `SEVERITY` | Band from the score: low >= 15, medium >= 30, high >= 50, critical >= 75 |
| `SCORE` | Sum of rule weights, capped at 100 |
| `PID` | Process ID at scan time |
| `PROCESS` | Process name |
| `USER` | Account that owns the process |
| `RULES` | Every rule that fired; open one with `rsd rules show <ID>` |
| `EVIDENCE` | The exact metadata that triggered the rules |

A single strong rule (for example RS-001, weight 55) plus one corroborating
rule is usually enough to act. A lone low-weight rule is a lead, not a verdict.

---

## Step 3 - Scan your own host

```powershell
python -m rsd scan
```

Useful variations:

```powershell
# Hide everything below medium confidence
python -m rsd scan --min-severity medium

# Plain text for logs and screenshots
python -m rsd scan --no-color
```

What you may see on a normal workstation:

- `node.exe -> cmd.exe` under a dev server (RS-002, medium) - expected if you
  run build scripts. Add an allowlist entry (Step 6).
- Nothing else is normal on a clean machine.

### If the connection table is denied

On some systems only an Administrator can read all sockets. `rsd` prints a note
to stderr and retries per process. For full coverage:

```powershell
# Run PowerShell as Administrator, then:
python -m rsd scan
```

On Linux, use `sudo` for the same reason. On macOS, `psutil` gives partial
connection data without root.

---

## Step 4 - Save evidence

A scan on its own is not evidence. Save the machine-readable and human-readable
forms together, and keep the command, time, and host with them.

```powershell
python -m rsd scan --json-out evidence\scan.json --md-out evidence\scan.md
```

Create the folder first if needed:

```powershell
New-Item -ItemType Directory -Force evidence | Out-Null
```

What each file is for:

| File | Use |
| --- | --- |
| `scan.json` | Machine parsing, diffing between scans, SIEM ingestion |
| `scan.md` | Human review, ticket attachment, report writing |

The JSON contains `meta` (host, platform, collection time), a `summary` per
severity, and one object per finding with the full rule list, evidence, and
ATT&CK mapping. Hash the artifacts before you move them:

```powershell
Get-FileHash evidence\scan.json, evidence\scan.md -Algorithm SHA256 |
    Format-Table -AutoSize
```

Record the hashes in the ticket. If a finding is real, preserve the process
table before you kill anything:

```powershell
Get-Process | Sort-Object Id |
    Export-Csv evidence\processes.csv -NoTypeInformation
Get-NetTCPConnection |
    Export-Csv evidence\connections.csv -NoTypeInformation
```

---

## Step 5 - Scan the demo as JSON (for scripting)

Learn the schema before you build automation on it:

```powershell
python -m rsd demo --json
python -m rsd demo --json | ConvertFrom-Json |
    Select-Object -ExpandProperty findings |
    Select-Object pid, process, score, severity, rules
```

Filter with Python if you prefer:

```powershell
python -m rsd demo --json | python -c "import json,sys; d=json.load(sys.stdin); [print(f['pid'], f['severity'], ','.join(r['id'] for r in f['rules'])) for f in d['findings']]"
```

---

## Step 6 - Tune out known-good noise with an allowlist

An allowlist is a JSON file. Start from the example:

```powershell
Copy-Item samples\allowlist.example.json allowlist.json
notepad allowlist.json
```

Format:

```json
{
  "process_names": ["sshd", "code"],
  "paths": ["C:\\Program Files\\Git\\usr\\bin\\bash.exe"],
  "pids": [],
  "rule_ids": ["RS-005"],
  "remote_cidrs": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
}
```

| Key | Effect |
| --- | --- |
| `process_names` | Suppress the whole process by name |
| `paths` | Suppress the whole process by executable path or folder |
| `pids` | Suppress one process ID (temporary, for investigations) |
| `rule_ids` | Mute one rule; other rules still score the process |
| `remote_cidrs` | Mute network hits whose destination is in these ranges |

Test the allowlist against the demo before trusting it on a real host:

```powershell
python -m rsd demo --allow allowlist.json
```

Apply it to a live scan:

```powershell
python -m rsd scan --allow allowlist.json
```

Rules for a safe allowlist:

1. Allowlist the exact binary path, never a bare shell name like `bash`.
2. Prefer `rule_ids` (mute one noisy rule) over suppressing the whole process.
3. Never allowlist a destination outside your own networks by CIDR.
4. Put the reason and ticket number in the same commit as the allowlist change.

The loader tolerates a UTF-8 BOM, so files saved by PowerShell 5.1 or Notepad
load without errors.

---

## Step 7 - Watch continuously

`watch` polls the host and prints only findings it has not seen before.

```powershell
python -m rsd watch --interval 5
```

- `--interval` seconds between scans (use `1` for short-lived shells)
- `--jsonl alerts.jsonl` appends each new finding as a JSON line
- `--min-severity high` prints only actionable findings
- Ctrl+C stops; the run summary names the host

Example for a triage box:

```powershell
python -m rsd watch --interval 2 --min-severity medium --jsonl alerts.jsonl
```

Run it in the background on Windows:

```powershell
Start-Process python -ArgumentList "-u","-m","rsd","watch","--interval","5","--jsonl","alerts.jsonl" -WindowStyle Hidden
```

On Linux, a systemd unit or `nohup`:

```bash
nohup python -m rsd watch --interval 5 --jsonl alerts.jsonl >watch.log 2>&1 &
```

Important: `watch` is polling, not event-driven. A shell that lives for less
than one interval can be missed. For production coverage, pair it with EDR
process events or the Sigma rules in `detections/` (Step 10).

---

## Step 8 - Use it in CI or a scheduled job

`--fail-on` returns exit code 1 when a finding at or above that severity
exists. That is what a pipeline or cron alert needs.

```powershell
python -m rsd scan --fail-on high --json-out scan.json
if ($LASTEXITCODE -ne 0) {
    Write-Error "Reverse-shell indicators at or above HIGH"
}
```

GitHub Actions sketch:

```yaml
- name: Reverse shell check
  run: |
    python -m pip install psutil
    python -m rsd scan --fail-on critical --md-out rsd-report.md
```

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Clean, or below the `--fail-on` threshold |
| `1` | Threshold met, or an allowlist failed to load |
| `2` | Runtime error (for example `psutil` missing) |
| `130` | Interrupted with Ctrl+C |

---

## Step 9 - Inspect and learn the rules

List every detection with its weight and confidence:

```powershell
python -m rsd rules list
```

Read one rule in full - description, ATT&CK mapping, remediation:

```powershell
python -m rsd rules show RS-001
python -m rsd rules show rs-008    # case-insensitive
```

Use this during triage: copy the evidence from the finding, then read the rule
to understand why it fired and what the next step is. Rule weights:

| ID | Signal | Weight |
| --- | --- | --- |
| RS-001 | Shell has socket stdio (Linux, no tty, no sshd ancestor) | 55 |
| RS-002 | Web/app server spawned a shell or interpreter | 30 |
| RS-003 | `bash -i` with no terminal | 20 |
| RS-004 | Known reverse-shell one-liner in the command line | 25 |
| RS-005 | Shell holds a session to an uncommon public port | 15-30 |
| RS-006 | `nc`/`socat` listening with execute | 25 |
| RS-007 | Process name does not match its executable | 20 |
| RS-008 | Encoded PowerShell | 30 |
| RS-009 | Office/browser/PDF reader spawned a shell | 30 |
| RS-010 | Interpreter running from a temp directory | 15 |

---

## Step 10 - Deploy the network and SIEM content

The detector covers the host. `detections/` covers the wire and central logs.

### Sigma (any SIEM)

```bash
python -m pip install sigma-cli
sigma convert -t splunk -p sysmon detections/sigma/*.yml
sigma convert -t microsoft365defender detections/sigma/*.yml
```

Backtest for 30 days before enabling. The rules are marked `experimental`.

### Suricata (plaintext only)

```bash
sudo cp detections/suricata/reverse_shell.rules /etc/suricata/rules/rsd.rules
# add "  - rsd.rules" under rule-files in /etc/suricata/suricata.yaml
sudo suricata -T -c /etc/suricata/suricata.yaml -v
```

These match shell banners, not ports. They cannot see TLS or SSH; that is
expected and is why the host rules exist.

### Splunk / Defender

- `detections/splunk/reverse_shell.spl` - saved searches
- `detections/sentinel/reverse_shell.kql` - advanced hunting

Adjust `index`, `sourcetype`, and field names for your environment.

---

## Step 11 - Study the C++ lab

The lab shows where the shell comes from: a memory-safety bug in a service
becomes code execution, which becomes a shell, which needs a channel home.

### Build (Windows, MSVC + AddressSanitizer)

```powershell
cd cpp-lab
.\build.ps1            # compile all ten samples
.\build.ps1 -Run       # also run the five hardened samples
.\build.ps1 -NoAsan    # portable binaries with no sanitizer runtime
```

### Build (Linux/macOS)

```bash
cd cpp-lab
./build.sh
./build.sh --plain
```

### Observe a vulnerable sample safely

ASan needs the MSVC toolset DLLs on `PATH`. Add them once per session:

```powershell
$cl = Get-ChildItem "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\*\bin\Hostx64\x64\cl.exe" |
    Select-Object -First 1
$env:PATH = (Split-Path $cl.FullName) + ";" + $env:PATH
```

Then run the use-after-free sample:

```powershell
.\build\vuln\02_use_after_free.exe
```

Expected:

```
ERROR: AddressSanitizer: heap-use-after-free
SUMMARY: AddressSanitizer: heap-use-after-free .../02_use_after_free.cpp:9 in main
```

For the buffer overflow, start with a short argument to confirm the baseline,
then a longer string to see the report:

```powershell
.\build\vuln\01_buffer_overflow.exe world
.\build\vuln\01_buffer_overflow.exe "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
```

For the integer overflow, use dimensions that overflow a 32-bit product:

```powershell
.\build\vuln\03_integer_overflow.exe 65536 65536
```

### Read the analysis

`cpp-lab/STUDY.md` has, per bug: the code, why it is unsafe, how the tool
reports it, the secure pattern, the review signal, and the CWE. The matched
`fixed/` sample is the reference implementation.

Safety rules: run these only on your own machine. They contain no shellcode,
no ROP chains, and no network code. Do not derive an exploit from them.

---

## Step 12 - Verify a change (contributors)

After editing rules, collection, or reporting:

```powershell
python -m unittest discover -s tests -v
python -m rsd demo --no-color
python -m compileall -q rsd
```

The 19 tests cover demo severities, allowlist behaviour (rule, process, path,
CIDR), severity thresholds, and JSON serialization. The demo output is the
contract: the same five findings, the same two benign processes excluded.

---

## Step 13 - Triage a real finding (playbook)

When `rsd` reports high or critical on a host you are responsible for:

1. **Preserve before you kill.** Save `scan.json`, the process list, and the
   connection table (Step 4). Hash the files.
2. **Confirm the identity.** `rsd rules show <ID>` for the rule; check the
   executable path and hash, the parent, and the account.
   ```powershell
   Get-Process -Id <PID> | Select-Object Id,Name,Path,StartTime
   Get-FileHash <path> -Algorithm SHA256
   ```
3. **Confirm the network side.** The destination and port are in the evidence.
   Check whether the destination is sanctioned; block it at the egress control
   if it is not.
4. **Check for siblings.** Same parent, same time window, same account. A web
   shell usually leaves more than one child.
5. **Contain.** Disable the account or isolate the host, not just the process -
   the parent service is probably compromised.
6. **Eradicate.** Patch the vulnerable component (see `cpp-lab/STUDY.md` for
   the class of bug), rebuild from a known-good image, rotate secrets the
   service could read.
7. **Recover and verify.** Re-scan, then `watch` for a day. A clean single
   scan is not proof; see the limitations below.
8. **Write it down.** Attach `scan.md`, the hashes, and the timeline to the
   ticket.

---

## Command reference

```text
python -m rsd demo [--json] [--json-out F] [--md-out F] [--allow F] [--fail-on SEV]
python -m rsd scan [--min-severity SEV] [--json] [--json-out F] [--md-out F]
                   [--allow F] [--fail-on SEV] [--no-color]
python -m rsd watch [--interval SEC] [--jsonl F] [--min-severity SEV] [--allow F]
python -m rsd rules list
python -m rsd rules show <ID>
python -m rsd --version
```

Severities, lowest to highest: `info`, `low`, `medium`, `high`, `critical`.

---

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `psutil is required for live collection` | Dependency missing | `python -m pip install psutil`, or use `demo` |
| `connection table denied` on stderr | Not enough privilege | Run as Administrator / `sudo` |
| `cannot load allowlist ... Unexpected UTF-8 BOM` | Old build; BOM in file | Fixed - the loader now reads `utf-8-sig` |
| Colored boxes instead of text | ANSI not supported | Add `--no-color` or set `NO_COLOR=1` |
| `command not found: rsd` | Not installed | Use `python -m rsd`, or `pip install -e .` |
| Windows samples exit `-1073741515` | ASan DLLs not on `PATH` | Add the MSVC `bin\Hostx64\x64` folder (Step 11) |
| Demo shows fewer findings than 5 | `--min-severity` or allowlist filtered them | Remove the filter to compare against the baseline |
| `ModuleNotFoundError: rsd` | Running outside the project root | `cd C:\Users\Beast\Projects\rsd-toolkit` first |

---

## Limitations (do not skip)

- **Metadata only.** No packet capture; the port alone is weak evidence. A
  clean scan is not proof of a clean host.
- **RS-001 is Linux-only.** Windows has no `/proc` fd evidence, so Windows
  leans on parent/child and command-line rules, which are easier to evade.
- **Polling misses short-lived shells.** Lower `--interval` or use EDR events.
- **Namespaces.** Processes in another container or WSL namespace may be
  invisible from the host.
- **No auto-response.** `rsd` reports; it never kills or isolates. That is
  deliberate - evidence first.
- **Encrypted C2.** Suricata sees plaintext only. Host and process telemetry
  are the only reliable view of TLS or SSH tunnels.

Use this only on hosts you own or are authorized to monitor.
