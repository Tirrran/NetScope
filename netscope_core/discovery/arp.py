from __future__ import annotations

from typing import Dict
import re

from netscope_core.adapters.os_commands import build_arp_cmd
from netscope_core.adapters.subprocess_runner import run_command

IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}([-:])){5}([0-9a-fA-F]{2})\b")


def _normalize_mac(mac: str) -> str:
    mac = mac.strip().lower().replace("-", ":")
    parts = mac.split(":")
    parts = [p.zfill(2) for p in parts]
    return ":".join(parts).upper()


def read_arp_table() -> Dict[str, str]:
    cmd = build_arp_cmd()
    rc, out, _ = run_command(cmd, timeout_sec=3.0)
    if rc != 0:
        return {}
    results: Dict[str, str] = {}
    for line in out.splitlines():
        ip_match = IP_RE.search(line)
        mac_match = MAC_RE.search(line)
        if not ip_match or not mac_match:
            continue
        ip = ip_match.group(1)
        mac = _normalize_mac(mac_match.group(0))
        results[ip] = mac
    return results
