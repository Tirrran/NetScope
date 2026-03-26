from __future__ import annotations

from typing import List, Optional
import time
import ipaddress
import re

from netscope_core.config import load_config
from netscope_core.discovery import discover_hosts
from netscope_core.identification import identify_devices
from netscope_core.monitoring.iface import rate_between, sample_interface
from netscope_core.monitoring.target import monitor_target
from netscope_core.monitoring.traffic import analyze_traffic, analyze_interface_traffic
from netscope_core.monitoring.health import health_check
from netscope_core.models import Device
from netscope_core.export.csv_export import export_devices_csv
from netscope_core.export.json_export import export_devices_json
from netscope_core.export.html_export import export_devices_html
from netscope_core.export.pdf_export import export_devices_pdf


class CliState:
    def __init__(self) -> None:
        self.devices: List[Device] = []
        self.last_cidr: Optional[str] = None
        self.selected_ips: List[str] = []


def run_discovery(
    state: CliState,
    config_path: str,
    cidr: Optional[str],
    use_tcp_probe: bool,
    use_external: bool,
    ping_count_override: Optional[int] = None,
    ping_timeout_override: Optional[float] = None,
    ping_concurrency_override: Optional[int] = None,
) -> List[Device]:
    cfg = load_config(config_path)
    disc = cfg["discovery"]
    ping_count = ping_count_override if ping_count_override is not None else disc["ping_count"]
    ping_timeout = (
        ping_timeout_override if ping_timeout_override is not None else disc["ping_timeout_sec"]
    )
    ping_concurrency = (
        ping_concurrency_override
        if ping_concurrency_override is not None
        else disc["ping_concurrency"]
    )
    cidr_used, devices = discover_hosts(
        cidr=cidr,
        ping_count=ping_count,
        ping_timeout_sec=ping_timeout,
        ping_concurrency=ping_concurrency,
        tcp_probe_ports=disc["tcp_probe_ports"],
        tcp_timeout_sec=disc["tcp_timeout_sec"],
        use_tcp_probe=use_tcp_probe,
        use_external=use_external,
    )
    state.devices = sort_devices_local_first(devices)
    state.last_cidr = cidr_used
    state.selected_ips = [d.ip for d in devices]
    return state.devices


def run_identification(
    state: CliState,
    config_path: str,
    devices: Optional[List[Device]] = None,
    use_nmap_override: Optional[bool] = None,
    nmap_timeout_override: Optional[float] = None,
) -> List[Device]:
    cfg = load_config(config_path)
    ident = cfg["identification"]
    use_nmap = ident.get("use_nmap", True)
    if use_nmap_override is not None:
        use_nmap = use_nmap_override
    nmap_timeout = ident.get("nmap_timeout_sec", 60.0)
    if nmap_timeout_override is not None:
        nmap_timeout = nmap_timeout_override
    devices = identify_devices(
        devices or state.devices,
        ident["port_scan_ports"],
        ident["port_scan_timeout_sec"],
        ident.get("risk_ports"),
        use_nmap=use_nmap,
        nmap_timeout_sec=nmap_timeout,
    )
    return devices


def run_interface_monitor(interface: Optional[str], interval_sec: float):
    first = sample_interface(interface)
    time.sleep(interval_sec)
    second = sample_interface(interface)
    return rate_between(first, second)


def run_target_monitor(ip: str, count: int, timeout_sec: float):
    return monitor_target(ip, count, timeout_sec)


def run_traffic_analysis(
    ip: str,
    interface: str,
    count: int = 20,
    duration_sec: float = 0.0,
    mac: Optional[str] = None,
):
    return analyze_traffic(
        ip, interface, count=count, duration_sec=duration_sec, mac=mac
    )


def run_interface_traffic(interface: str, count: int = 200, duration_sec: float = 5.0):
    return analyze_interface_traffic(
        interface, count=count, duration_sec=duration_sec
    )


def run_health_check(dns_host: str = "example.com", internet_ip: str = "1.1.1.1"):
    return health_check(dns_host=dns_host, internet_ip=internet_ip)


def run_export(devices: List[Device], path: str) -> None:
    lower = path.lower()
    if lower.endswith(".json"):
        export_devices_json(devices, path)
    elif lower.endswith(".csv"):
        export_devices_csv(devices, path)
    elif lower.endswith(".html"):
        export_devices_html(devices, path)
    elif lower.endswith(".pdf"):
        export_devices_pdf(devices, path)
    else:
        raise ValueError("Export path must end with .json, .csv, .html or .pdf")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def select_devices(
    state: CliState, selection: str, devices: Optional[List[Device]] = None
) -> List[Device]:
    devices = devices or state.devices
    if not devices:
        state.selected_ips = []
        return []
    value = selection.strip().lower()
    if not value or value == "all":
        state.selected_ips = [d.ip for d in devices]
        return devices
    if value == "local":
        selected = [d for d in devices if d.is_local]
        state.selected_ips = [d.ip for d in selected]
        return selected

    tokens = re.split(r"[\\s,]+", selection.strip())
    index_set: set[int] = set()
    ip_set: set[str] = set()
    for token in tokens:
        if not token:
            continue
        if "-" in token and token.replace("-", "").isdigit():
            start_s, end_s = token.split("-", 1)
            if start_s.isdigit() and end_s.isdigit():
                start = int(start_s)
                end = int(end_s)
                if start > end:
                    start, end = end, start
                for idx in range(start, end + 1):
                    index_set.add(idx)
            continue
        if token.isdigit():
            index_set.add(int(token))
            continue
        if _is_ip(token):
            ip_set.add(token)

    selected: List[Device] = []
    for idx, dev in enumerate(devices, start=1):
        if idx in index_set or dev.ip in ip_set:
            selected.append(dev)
    state.selected_ips = [d.ip for d in selected]
    return selected


def get_selected_devices(state: CliState) -> List[Device]:
    if not state.selected_ips:
        return state.devices
    ip_set = set(state.selected_ips)
    return [d for d in state.devices if d.ip in ip_set]


def merge_devices(state: CliState, updated: List[Device]) -> None:
    updated_map = {d.ip: d for d in updated}
    merged: List[Device] = []
    for dev in state.devices:
        merged.append(updated_map.get(dev.ip, dev))
    state.devices = sort_devices_local_first(merged)


def sort_devices_local_first(devices: List[Device]) -> List[Device]:
    return sorted(devices, key=lambda d: (not d.is_local, d.ip))
