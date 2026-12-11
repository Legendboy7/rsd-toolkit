"""Live process and connection collection via psutil.

Collection is read-only and best-effort: a process we cannot inspect is
skipped with a note instead of aborting the scan. On Linux we additionally
record whether file descriptors 0/1/2 point at sockets, which is the
strongest single reverse-shell indicator.
"""

from __future__ import annotations

import os
import platform
import socket
import time
from dataclasses import dataclass, field
from typing import Any

try:
    import psutil
except ImportError:  # pragma: no cover - exercised only without the dep
    psutil = None  # type: ignore[assignment]

from .models import Conn, Proc


@dataclass
class Snapshot:
    procs: dict[int, Proc] = field(default_factory=dict)
    conns: list[Conn] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    platform: str | None = None


def _require_psutil() -> None:
    if psutil is None:
        raise RuntimeError(
            "psutil is required for live collection. Install it with "
            "`python -m pip install psutil`, or run `rsd scan --demo`."
        )


def _socket_stdio(pid: int) -> tuple[bool, tuple[int, ...]]:
    """Linux: check whether fd 0/1/2 are sockets. No-op elsewhere."""
    if os.name == "nt":
        return False, ()
    fds: list[int] = []
    for fd in (0, 1, 2):
        try:
            target = os.readlink(f"/proc/{pid}/fd/{fd}")
        except OSError:
            continue
        if target.startswith("socket:["):
            fds.append(fd)
    return bool(fds), tuple(fds)


def _conn_from(pid: int, c: Any) -> Conn | None:
    try:
        if not c.raddr and not c.laddr:
            return None
        laddr, lport = (c.laddr[0], c.laddr[1]) if c.laddr else ("", 0)
        raddr, rport = (c.raddr[0], c.raddr[1]) if c.raddr else ("", 0)
        family = "inet6" if c.family == socket.AF_INET6 else "inet"
        return Conn(
            pid=pid,
            laddr=str(laddr),
            lport=int(lport),
            raddr=str(raddr),
            rport=int(rport),
            status=str(c.status),
            family=family,
        )
    except (IndexError, TypeError, ValueError):
        return None


def collect_live(include_connections: bool = True) -> Snapshot:
    _require_psutil()
    snap = Snapshot(
        meta={
            "host": socket.gethostname(),
            "platform": platform.platform(),
            "python": platform.python_version(),
            "psutil": getattr(psutil, "__version__", "unknown"),
            "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "mode": "live",
        }
    )

    attrs = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time", "cwd"]
    for p in psutil.process_iter(attrs=attrs, ad_value=None):
        info = p.info
        pid = info.get("pid")
        if pid is None:
            continue
        name = info.get("name") or ""
        cmdline = tuple(info.get("cmdline") or ())
        tty = ""
        if os.name != "nt":
            try:
                tty = p.terminal() or ""
            except (psutil.Error, OSError):
                tty = ""
        sock, fds = _socket_stdio(pid)
        snap.procs[pid] = Proc(
            pid=pid,
            ppid=int(info.get("ppid") or 0),
            name=name,
            exe=info.get("exe") or "",
            cmdline=cmdline,
            username=info.get("username") or "",
            create_time=float(info.get("create_time") or 0.0),
            cwd=info.get("cwd") or "",
            tty=tty,
            socket_stdio=sock,
            stdio_sockets=fds,
        )

    if include_connections:
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.pid is None:
                    continue
                conv = _conn_from(c.pid, c)
                if conv:
                    snap.conns.append(conv)
        except (psutil.AccessDenied, PermissionError) as exc:
            snap.errors.append(
                f"connection table denied ({exc}); retrying per-process"
            )
            for pid in list(snap.procs):
                try:
                    proc = psutil.Process(pid)
                    for c in proc.connections(kind="inet"):
                        conv = _conn_from(pid, c)
                        if conv:
                            snap.conns.append(conv)
                except (psutil.Error, OSError):
                    continue

    return snap
