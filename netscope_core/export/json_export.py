from __future__ import annotations

from typing import List
import json

from netscope_core.models import Device


def _device_to_dict(device: Device) -> dict:
    return {
        "ip": device.ip,
        "mac": device.mac,
        "vendor": device.vendor,
        "hostname": device.hostname,
        "device_type": device.device_type,
        "device_name": device.device_name,
        "os_name": device.os_name,
        "is_local": device.is_local,
        "alive": device.alive,
        "latency_ms": device.latency_ms,
        "open_ports": [
            {
                "port": p.port,
                "service": p.service,
                "risk": p.risk,
            }
            for p in device.open_ports
        ],
        "risk_flags": [
            {
                "port": r.port,
                "label": r.label,
                "severity": r.severity,
            }
            for r in device.risk_flags
        ],
        "roles": device.roles,
    }


def export_devices_json(devices: List[Device], path: str) -> None:
    data = [_device_to_dict(d) for d in devices]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
