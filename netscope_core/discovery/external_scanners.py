from __future__ import annotations

from typing import Dict, List, Optional, Tuple
import re

from netscope_core.adapters.os_commands import (
    build_arp_scan_cmd,
    build_nmap_ping_cmd,
    find_executable,
)
from netscope_core.adapters.subprocess_runner import run_command

IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}([-:])){5}([0-9a-fA-F]{2})\b")


def nmap_discover(cidr: str) -> List[str]:
    if not find_executable("nmap"):
        return []
    cmd = build_nmap_ping_cmd(cidr)
    rc, out, _ = run_command(cmd, timeout_sec=60.0)
    if rc != 0:
        return []
    found: List[str] = []
    for line in out.splitlines():
        if "Nmap scan report for" not in line:
            continue
        match = IP_RE.search(line)
        if match:
            found.append(match.group(1))
    return found


def arp_scan_discover(interface: Optional[str] = None) -> Dict[str, str]:
    if not find_executable("arp-scan"):
        return {}
    cmd = build_arp_scan_cmd(interface)
    rc, out, _ = run_command(cmd, timeout_sec=60.0)
    if rc != 0:
        return {}
    results: Dict[str, str] = {}
    for line in out.splitlines():
        ip_match = IP_RE.search(line)
        mac_match = MAC_RE.search(line)
        if not ip_match or not mac_match:
            continue
        results[ip_match.group(1)] = mac_match.group(0).upper()
    return results
