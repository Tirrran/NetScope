from __future__ import annotations

from typing import List, Set
import platform
import re
import psutil

from netscope_core.adapters.os_commands import detect_os, find_executable
from netscope_core.adapters.subprocess_runner import run_command
from netscope_core.identification.port_scan import SERVICE_MAP
from netscope_core.models import PortInfo


_PORT_RE = re.compile(r":(\\d+)")


def local_open_ports() -> List[PortInfo]:
    ports: Set[int] = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == psutil.CONN_LISTEN and conn.laddr:
                ports.add(conn.laddr.port)
    except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
        ports = set()

    if not ports:
        ports = _fallback_netstat_ports()

    results: List[PortInfo] = []
    for port in sorted(ports):
        results.append(PortInfo(port=port, open=True, service=SERVICE_MAP.get(port, "")))
    return results


def local_os_name() -> str:
    try:
        return platform.platform()
    except Exception:
        return ""


def _fallback_netstat_ports() -> Set[int]:
    if not find_executable("netstat"):
        return set()
    os_name = detect_os()
    cmd = ["netstat", "-an"]
    if os_name == "windows":
        cmd = ["netstat", "-an"]
    rc, out, _ = run_command(cmd, timeout_sec=5.0)
    if rc != 0:
        return set()
    ports: Set[int] = set()
    for line in out.splitlines():
        line_upper = line.upper()
        if "LISTEN" not in line_upper:
            continue
        match = _PORT_RE.search(line)
        if match:
            ports.add(int(match.group(1)))
    return ports
