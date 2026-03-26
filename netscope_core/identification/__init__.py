from __future__ import annotations

from typing import Iterable, List

from netscope_core.models import Device
from netscope_core.identification.dns import reverse_dns
from netscope_core.identification.device_type import guess_device_name, guess_device_type
from netscope_core.identification.local import local_open_ports, local_os_name
from netscope_core.identification.nmap_fingerprint import map_device_type, nmap_fingerprint
from netscope_core.identification.oui import lookup_vendor
from netscope_core.identification.port_scan import scan_ports
from netscope_core.identification.risk import assess_risks, infer_roles


def identify_device(
    device: Device,
    ports: Iterable[int],
    timeout_sec: float,
    risk_ports: Iterable[int] | None = None,
    use_nmap: bool = True,
    nmap_timeout_sec: float = 60.0,
) -> Device:
    if device.mac:
        device.vendor = lookup_vendor(device.mac)
    nmap_data = {}
    if use_nmap and not device.is_local and device.alive is not False:
        nmap_data = nmap_fingerprint(device.ip, timeout_sec=nmap_timeout_sec)

    if device.is_local:
        device.os_name = local_os_name()
        local_ports = local_open_ports()
        device.open_ports = local_ports if local_ports else scan_ports(device.ip, ports, timeout_sec)
        if not device.hostname:
            device.hostname = reverse_dns(device.ip)
    else:
        if not device.hostname:
            device.hostname = reverse_dns(device.ip)
        device.open_ports = scan_ports(device.ip, ports, timeout_sec)
        if nmap_data.get("hostname") and not device.hostname:
            device.hostname = nmap_data["hostname"]
        if nmap_data.get("vendor") and not device.vendor:
            device.vendor = nmap_data["vendor"]
        if nmap_data.get("os_details") and not device.os_name:
            device.os_name = nmap_data["os_details"]
        elif nmap_data.get("os_running") and not device.os_name:
            device.os_name = nmap_data["os_running"]
        elif nmap_data.get("service_info") and not device.os_name:
            info = nmap_data["service_info"]
            if "OS:" in info:
                device.os_name = info.split("OS:")[1].split(";")[0].strip()
    device.risk_flags = assess_risks(device.open_ports, risk_ports)
    device.roles = infer_roles(device.open_ports)
    nmap_type = map_device_type(nmap_data.get("device_type"))
    device.device_type = guess_device_type(device, nmap_type)
    device.device_name = guess_device_name(device)
    return device


def identify_devices(
    devices: List[Device],
    ports: Iterable[int],
    timeout_sec: float,
    risk_ports: Iterable[int] | None = None,
    use_nmap: bool = True,
    nmap_timeout_sec: float = 60.0,
) -> List[Device]:
    results: List[Device] = []
    for device in devices:
        results.append(
            identify_device(
                device,
                ports,
                timeout_sec,
                risk_ports,
                use_nmap=use_nmap,
                nmap_timeout_sec=nmap_timeout_sec,
            )
        )
    return results
