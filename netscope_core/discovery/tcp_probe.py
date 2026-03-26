from __future__ import annotations

from typing import Iterable, List
import socket


def check_port(ip: str, port: int, timeout_sec: float) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_sec)
    try:
        result = sock.connect_ex((ip, port))
        return result == 0
    finally:
        sock.close()


def probe_ports(ip: str, ports: Iterable[int], timeout_sec: float) -> List[int]:
    open_ports: List[int] = []
    for port in ports:
        if check_port(ip, port, timeout_sec):
            open_ports.append(port)
    return open_ports
