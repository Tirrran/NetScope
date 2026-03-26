from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Tuple
import concurrent.futures
import ipaddress

from netscope_core.models import Device
from netscope_core.discovery.arp import read_arp_table
from netscope_core.discovery.external_scanners import arp_scan_discover, nmap_discover
from netscope_core.discovery.ping_sweep import ping_sweep
from netscope_core.discovery.tcp_probe import probe_ports
from netscope_core.discovery.utils import (
    get_default_network,
    get_default_gateway,
    get_local_device,
)


def _list_hosts(cidr: str) -> List[str]:
    network = ipaddress.ip_network(cidr, strict=False)
    return [str(ip) for ip in network.hosts()]


def _tcp_probe_sweep(
    ips: Iterable[str],
    ports: List[int],
    timeout_sec: float,
    concurrency: int,
) -> List[str]:
    alive: List[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
        future_map = {
            executor.submit(probe_ports, ip, ports, timeout_sec): ip for ip in ips
        }
        for future in concurrent.futures.as_completed(future_map):
            ip = future_map[future]
            try:
                open_ports = future.result()
            except Exception:
                open_ports = []
            if open_ports:
                alive.append(ip)
    return alive


def discover_hosts(
    cidr: Optional[str],
    ping_count: int,
    ping_timeout_sec: float,
    ping_concurrency: int,
    tcp_probe_ports: List[int],
    tcp_timeout_sec: float,
    use_tcp_probe: bool = False,
    use_external: bool = False,
) -> Tuple[str, List[Device]]:
    if not cidr or cidr == "auto":
        cidr = get_default_network()
    if not cidr:
        raise RuntimeError("Unable to determine local network")

    hosts = _list_hosts(cidr)
    devices: Dict[str, Device] = {}

    local_device = get_local_device()
    if local_device:
        devices[local_device.ip] = local_device

    gateway_ip = get_default_gateway()
    if gateway_ip:
        dev = devices.setdefault(gateway_ip, Device(ip=gateway_ip))
        dev.is_gateway = True

    arp_table = read_arp_table()
    for ip, mac in arp_table.items():
        devices[ip] = Device(ip=ip, mac=mac)

    if use_external:
        for ip in nmap_discover(cidr):
            devices.setdefault(ip, Device(ip=ip))
        arp_scan = arp_scan_discover()
        for ip, mac in arp_scan.items():
            dev = devices.setdefault(ip, Device(ip=ip))
            if mac:
                dev.mac = mac

    alive = ping_sweep(
        hosts,
        timeout_sec=ping_timeout_sec,
        concurrency=ping_concurrency,
        count=ping_count,
    )
    for ip in alive:
        devices.setdefault(ip, Device(ip=ip)).alive = True

    if use_tcp_probe:
        tcp_alive = _tcp_probe_sweep(
            hosts, tcp_probe_ports, tcp_timeout_sec, ping_concurrency
        )
        for ip in tcp_alive:
            devices.setdefault(ip, Device(ip=ip)).alive = True

    return cidr, sorted(devices.values(), key=lambda d: d.ip)
