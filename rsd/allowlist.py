"""Allowlist handling.

An allowlist is a JSON file. Every field is optional and additive:

.. code-block:: json

    {
      "process_names": ["sshd", "code"],
      "paths": ["C:\\\\Program Files\\\\Git\\\\usr\\\\bin\\\\bash.exe"],
      "pids": [],
      "rule_ids": ["RS-005"],
      "remote_cidrs": ["10.0.0.0/8", "192.168.0.0/16"]
    }

``process_names``, ``paths`` and ``pids`` suppress a process entirely.
``rule_ids`` and ``remote_cidrs`` suppress individual hits, so a noisy rule
can be muted without hiding the process.
"""

from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Hit, Proc


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(path)) if path else ""


@dataclass
class Allowlist:
    process_names: set[str] = field(default_factory=set)
    paths: list[str] = field(default_factory=list)
    pids: set[int] = field(default_factory=set)
    rule_ids: set[str] = field(default_factory=set)
    remote_cidrs: list[Any] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path) -> "Allowlist":
        # utf-8-sig tolerates the BOM that PowerShell 5.1 and Notepad add.
        raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        if not isinstance(raw, dict):
            raise ValueError("allowlist must be a JSON object")

        names = {str(n).lower() for n in raw.get("process_names", [])}
        paths = [_norm(str(p)) for p in raw.get("paths", [])]
        pids = {int(p) for p in raw.get("pids", [])}
        rules = {str(r).upper() for r in raw.get("rule_ids", [])}
        nets = []
        for cidr in raw.get("remote_cidrs", []):
            try:
                nets.append(ipaddress.ip_network(str(cidr), strict=False))
            except ValueError:
                continue
        return cls(names, paths, pids, rules, nets)

    def ignores_process(self, proc: Proc) -> bool:
        if proc.pid in self.pids:
            return True
        if proc.name.lower() in self.process_names:
            return True
        exe = _norm(proc.exe)
        if exe:
            for prefix in self.paths:
                if exe == prefix or exe.startswith(prefix.rstrip("\\/") + os.sep):
                    return True
        return False

    def ignores_hit(self, hit: Hit) -> bool:
        if hit.rule_id.upper() in self.rule_ids:
            return True
        if hit.remote:
            try:
                ip = ipaddress.ip_address(hit.remote)
            except ValueError:
                return False
            for net in self.remote_cidrs:
                if ip in net:
                    return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "process_names": sorted(self.process_names),
            "paths": [p for p in self.paths],
            "pids": sorted(self.pids),
            "rule_ids": sorted(self.rule_ids),
            "remote_cidrs": [str(n) for n in self.remote_cidrs],
        }
