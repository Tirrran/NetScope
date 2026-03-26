from __future__ import annotations

from typing import Dict, Optional
import re

from netscope_core.adapters.os_commands import find_executable
from netscope_core.adapters.subprocess_runner import run_command

_DEVICE_TYPE_RE = re.compile(r"^Device type:\s*(.+)$", re.IGNORECASE)
_RUNNING_RE = re.compile(r"^Running:\s*(.+)$", re.IGNORECASE)
_OS_DETAILS_RE = re.compile(r"^OS details:\s*(.+)$", re.IGNORECASE)
_SERVICE_INFO_RE = re.compile(r"^Service Info:\s*(.+)$", re.IGNORECASE)
_MAC_RE = re.compile(r"^MAC Address:\s*([0-9A-Fa-f:]+)\s*\((.+?)\)")
_SCAN_REPORT_RE = re.compile(r"^Nmap scan report for (.+)$")


def nmap_fingerprint(ip: str, timeout_sec: float = 60.0) -> Dict[str, str]:
    if not find_executable("nmap"):
        return {}
    cmd = [
        "nmap",
        "-sV",
        "-O",
        "--osscan-guess",
        "-Pn",
        ip,
    ]
    rc, out, _ = run_command(cmd, timeout_sec=timeout_sec)
    if rc != 0:
        return {}

    result: Dict[str, str] = {}
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        match = _SCAN_REPORT_RE.match(line)
        if match:
            host_part = match.group(1)
            if "(" in host_part and host_part.endswith(")"):
                name = host_part.split("(")[0].strip()
                if name and name != ip:
                    result["hostname"] = name
        match = _DEVICE_TYPE_RE.match(line)
        if match:
            result["device_type"] = match.group(1)
        match = _RUNNING_RE.match(line)
        if match:
            result["os_running"] = match.group(1)
        match = _OS_DETAILS_RE.match(line)
        if match:
            result["os_details"] = match.group(1)
        match = _SERVICE_INFO_RE.match(line)
        if match:
            result["service_info"] = match.group(1)
        match = _MAC_RE.match(line)
        if match:
            result["mac"] = match.group(1).upper()
            result["vendor"] = match.group(2).strip()

    return result


def map_device_type(raw: Optional[str]) -> str:
    if not raw:
        return ""
    raw_lower = raw.lower()
    if "router" in raw_lower:
        return "роутер"
    if "switch" in raw_lower:
        return "коммутатор"
    if "printer" in raw_lower:
        return "принтер"
    if "wap" in raw_lower or "wireless" in raw_lower:
        return "точка доступа"
    if "camera" in raw_lower:
        return "камера"
    if "media" in raw_lower:
        return "медиаплеер"
    if "voip" in raw_lower:
        return "телефон"
    if "storage" in raw_lower or "nas" in raw_lower:
        return "хранилище"
    if "general purpose" in raw_lower:
        return "компьютер"
    return raw
