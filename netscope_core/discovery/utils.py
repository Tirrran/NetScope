from __future__ import annotations

from typing import Optional, Tuple
import ipaddress
import re
import socket
import psutil

from netscope_core.models import Device
from netscope_core.adapters.os_commands import detect_os, find_executable
from netscope_core.adapters.subprocess_runner import run_command

IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

def get_primary_ipv4() -> Optional[Tuple[str, str]]:
    for _, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family != socket.AF_INET:
                continue
            ip = addr.address
            if ip.startswith("127.") or ip.startswith("169.254."):
                continue
            netmask = addr.netmask or "255.255.255.0"
            return ip, netmask
    return None


def get_default_network() -> Optional[str]:
    result = get_primary_ipv4()
    if not result:
        return None
    ip, netmask = result
    network = ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
    return str(network)


def get_local_device() -> Optional[Device]:
    hostname = socket.gethostname()
    ip = ""
    mac = ""
    for iface, addrs in psutil.net_if_addrs().items():
        mac_candidate = ""
        ip_candidate = ""
        for addr in addrs:
            if addr.family == socket.AF_INET:
                if addr.address.startswith("127.") or addr.address.startswith("169.254."):
                    continue
                ip_candidate = addr.address
            elif getattr(psutil, "AF_LINK", object()) == addr.family:
                mac_candidate = addr.address
        if ip_candidate:
            ip = ip_candidate
            mac = mac_candidate
            break
    if not ip:
        return None
    return Device(ip=ip, mac=mac, hostname=hostname, is_local=True)


def get_default_gateway() -> Optional[str]:
    os_name = detect_os()
    if os_name == "linux":
        if find_executable("ip"):
            rc, out, _ = run_command(["ip", "route", "show", "default"], timeout_sec=2.0)
            if rc == 0:
                match = re.search(r"default via (\\d{1,3}(?:\\.\\d{1,3}){3})", out)
                if match:
                    return match.group(1)
        if find_executable("route"):
            rc, out, _ = run_command(["route", "-n"], timeout_sec=2.0)
            if rc == 0:
                for line in out.splitlines():
                    if line.startswith("0.0.0.0"):
                        parts = line.split()
                        if len(parts) >= 2:
                            return parts[1]
    if os_name == "darwin":
        if find_executable("route"):
            rc, out, _ = run_command(["route", "-n", "get", "default"], timeout_sec=2.0)
            if rc == 0:
                for line in out.splitlines():
                    line = line.strip()
                    if line.startswith("gateway:"):
                        return line.split("gateway:")[1].strip()
    if os_name == "windows":
        rc, out, _ = run_command(["route", "print", "-4"], timeout_sec=3.0)
        if rc == 0:
            for line in out.splitlines():
                line = line.strip()
                if not line:
                    continue
                if line.startswith("0.0.0.0"):
                    parts = line.split()
                    if len(parts) >= 3:
                        return parts[2]
    return None
