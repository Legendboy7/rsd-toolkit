# Detection Content

Four layers, each blind to something the others see.

| Layer | Sees | Blind to |
| --- | --- | --- |
| `rsd` (local) | Process ancestry, cmdline, socket ownership | Packets, other hosts |
| Sigma | Central process-creation logs | Hosts without EDR/auditd |
| Suricata | Plaintext payload and flow | TLS, SSH, encrypted C2 |
| SPL/KQL | Everything your SIEM ingests | Unlogged endpoints |

Deploy all four only if you can tune them. A noisy rule is worse than no rule.

## Sigma

Convert for your backend instead of hand-writing each query:

```bash
sigma convert -t splunk -p sysmon detections/sigma/*.yml
sigma convert -t microsoft365defender detections/sigma/*.yml
```

Rules are `experimental`. Backtest 30 days before promoting them.

## Suricata

```bash
sudo cp suricata/reverse_shell.rules /etc/suricata/rules/rsd.rules
# add:  - rsd.rules   under rule-files in /etc/suricata/suricata.yaml
sudo suricata -T -c /etc/suricata/suricata.yaml -v
```

The rules match banners, not ports. A reverse shell on 443 over TLS will not
match; that is expected. Do not widen them into "any connection on port 4444",
which mostly produces false positives from games and dev tools.

## SPL / KQL

Both assume Sysmon Event ID 1 or Defender `DeviceProcessEvents`. Adjust
`index`, `sourcetype`, and field names. Test with a lab host, never by running
Atomic Red Team on production.

## Why the combination works

A memory-corruption bug in a service (see `cpp-lab/`) becomes RCE, the attacker
spawns a shell, and the shell needs a channel home. Sigma catches the spawn,
Suricata catches plaintext C2, `rsd` catches the socket-bound shell, and the
SIEM ties them together by host and time. Each layer alone is a hint; the
sequence is the finding.
