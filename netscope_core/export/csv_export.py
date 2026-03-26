from __future__ import annotations

from typing import List
import csv

from netscope_core.models import Device


def export_devices_csv(devices: List[Device], path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "ip",
                "mac",
                "vendor",
                "hostname",
                "device_type",
                "device_name",
                "os_name",
                "is_local",
                "alive",
                "open_ports",
                "risk_flags",
                "roles",
            ]
        )
        for d in devices:
            ports = ";".join(str(p.port) for p in d.open_ports)
            risks = ";".join(f"{r.port}:{r.label}" for r in d.risk_flags)
            roles = ";".join(d.roles)
            writer.writerow(
                [
                    d.ip,
                    d.mac,
                    d.vendor,
                    d.hostname,
                    d.device_type,
                    d.device_name,
                    d.os_name,
                    d.is_local,
                    d.alive,
                    ports,
                    risks,
                    roles,
                ]
            )
