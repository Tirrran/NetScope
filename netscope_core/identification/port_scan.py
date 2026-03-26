from __future__ import annotations

from typing import Dict, Iterable, List

from netscope_core.discovery.tcp_probe import probe_ports
from netscope_core.models import PortInfo

SERVICE_MAP: Dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    80: "http",
    110: "pop3",
    139: "netbios",
    143: "imap",
    161: "snmp",
    1900: "ssdp",
    443: "https",
    445: "smb",
    515: "lp",
    548: "afp",
    554: "rtsp",
    3306: "mysql",
    3389: "rdp",
    7000: "airplay",
    7001: "airplay-tls",
    5432: "postgres",
    6379: "redis",
    62078: "ios-lockdown",
    8291: "winbox",
    8443: "https-alt",
    10001: "ubnt-mgmt",
    8080: "http-alt",
    9100: "printer",
    37777: "camera",
}


def scan_ports(ip: str, ports: Iterable[int], timeout_sec: float) -> List[PortInfo]:
    open_ports = probe_ports(ip, ports, timeout_sec)
    results: List[PortInfo] = []
    for port in ports:
        is_open = port in open_ports
        service = SERVICE_MAP.get(port, "")
        results.append(PortInfo(port=port, open=is_open, service=service))
    return [p for p in results if p.open]
