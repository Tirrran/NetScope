from __future__ import annotations

from typing import List, Optional, Tuple
import time

from netscope_core.discovery.arp import read_arp_table
from netscope_core.discovery.ping_sweep import ping_once
from netscope_core.models import MonitorResult


def monitor_target(
    ip: str,
    count: int,
    timeout_sec: float,
    interval_sec: float = 1.0,
) -> MonitorResult:
    samples: List[Tuple[float, Optional[float]]] = []
    mac_changes: List[Tuple[float, str, str]] = []
    last_mac: Optional[str] = None

    for _ in range(count):
        ts = time.time()
        ok, latency = ping_once(ip, timeout_sec)
        samples.append((ts, latency if ok else None))

        arp = read_arp_table()
        current_mac = arp.get(ip, "")
        if last_mac and current_mac and current_mac != last_mac:
            mac_changes.append((ts, last_mac, current_mac))
        if current_mac:
            last_mac = current_mac

        time.sleep(interval_sec)

    total = len(samples)
    success = len([s for s in samples if s[1] is not None])
    loss = ((total - success) / total * 100.0) if total else 0.0
    latencies = [s[1] for s in samples if s[1] is not None]
    avg_latency = sum(latencies) / len(latencies) if latencies else None

    return MonitorResult(
        ip=ip,
        samples=samples,
        packet_loss=loss,
        avg_latency_ms=avg_latency,
        mac_changes=mac_changes,
    )
