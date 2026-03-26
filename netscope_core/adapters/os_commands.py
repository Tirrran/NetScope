from __future__ import annotations

from typing import List, Optional
import platform
import shutil


def detect_os() -> str:
    system = platform.system().lower()
    if "windows" in system:
        return "windows"
    if "darwin" in system:
        return "darwin"
    return "linux"


def find_executable(name: str) -> Optional[str]:
    return shutil.which(name)


def build_ping_cmd(ip: str, count: int, timeout_sec: float) -> List[str]:
    os_name = detect_os()
    if os_name == "windows":
        timeout_ms = int(timeout_sec * 1000)
        return ["ping", "-n", str(count), "-w", str(timeout_ms), ip]
    return ["ping", "-c", str(count), "-n", ip]


def build_arp_cmd() -> List[str]:
    os_name = detect_os()
    if os_name == "linux" and find_executable("ip"):
        return ["ip", "neigh"]
    return ["arp", "-a"]


def build_nmap_ping_cmd(cidr: str) -> List[str]:
    return ["nmap", "-sn", cidr]


def build_arp_scan_cmd(interface: Optional[str] = None) -> List[str]:
    cmd = ["arp-scan", "--localnet"]
    if interface:
        cmd.extend(["--interface", interface])
    return cmd


def build_tcpdump_cmd(interface: str, count: int = 10) -> List[str]:
    # -l forces line-buffered output so short captures are visible in GUI logs.
    return ["tcpdump", "-i", interface, "-c", str(count), "-n", "-l"]


def build_tshark_cmd(interface: str, count: int = 10) -> List[str]:
    return ["tshark", "-i", interface, "-c", str(count), "-n"]
