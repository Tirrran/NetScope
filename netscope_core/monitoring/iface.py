from __future__ import annotations

from typing import Optional, Tuple
import time
import psutil

from netscope_core.models import InterfaceRate, InterfaceSample


def sample_interface(interface: Optional[str] = None) -> InterfaceSample:
    if interface:
        counters = psutil.net_io_counters(pernic=True).get(interface)
        if counters is None:
            raise RuntimeError(f"Interface not found: {interface}")
    else:
        counters = psutil.net_io_counters()
    return InterfaceSample(
        timestamp=time.time(),
        bytes_sent=counters.bytes_sent,
        bytes_recv=counters.bytes_recv,
        packets_sent=counters.packets_sent,
        packets_recv=counters.packets_recv,
        errin=counters.errin,
        errout=counters.errout,
        dropin=counters.dropin,
        dropout=counters.dropout,
    )


def rate_between(first: InterfaceSample, second: InterfaceSample) -> InterfaceRate:
    interval = max(0.001, second.timestamp - first.timestamp)
    bytes_sent_delta = second.bytes_sent - first.bytes_sent
    bytes_recv_delta = second.bytes_recv - first.bytes_recv
    packets_sent_delta = second.packets_sent - first.packets_sent
    packets_recv_delta = second.packets_recv - first.packets_recv
    return InterfaceRate(
        interval_sec=interval,
        bytes_sent_per_sec=bytes_sent_delta / interval,
        bytes_recv_per_sec=bytes_recv_delta / interval,
        packets_sent_per_sec=packets_sent_delta / interval,
        packets_recv_per_sec=packets_recv_delta / interval,
        bytes_sent_delta=bytes_sent_delta,
        bytes_recv_delta=bytes_recv_delta,
        packets_sent_delta=packets_sent_delta,
        packets_recv_delta=packets_recv_delta,
    )
