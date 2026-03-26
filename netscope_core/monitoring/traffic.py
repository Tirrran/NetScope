from __future__ import annotations

from typing import Dict, List, Tuple, Optional
import re
import time

import psutil

from netscope_core.monitoring.pcap import capture_packets
from netscope_core.models import TrafficSummary, InterfaceTrafficSummary, CaptureAttempt

_LENGTH_RE = re.compile(r"length\s+(\d+)", re.IGNORECASE)
_LEN_EQ_RE = re.compile(r"len\s*=\s*(\d+)", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_PHYSICAL_HINTS = ("en", "eth", "wlan", "wifi", "wl")
_VIRTUAL_HINTS = (
    "anpi",
    "utun",
    "awdl",
    "llw",
    "bridge",
    "vboxnet",
    "docker",
    "br-",
    "virbr",
    "vmnet",
    "tailscale",
    "zt",
    "tun",
    "tap",
)
_MAX_FALLBACK_INTERFACES = 6


def _iface_priority(name: str) -> tuple[int, str]:
    low = name.lower()
    if low in ("en0", "eth0", "wlan0", "wi-fi", "wifi"):
        return (0, low)
    if low.startswith("en"):
        return (1, low)
    if low.startswith(("eth", "wlan", "wifi", "wl")):
        return (2, low)
    return (3, low)


def _classify_protocol(line: str) -> str:
    upper = line.upper()
    if "ARP" in upper:
        return "ARP"
    if "ICMP" in upper:
        return "ICMP"
    if "UDP" in upper:
        return "UDP"
    if "TCP" in upper:
        return "TCP"
    if "IP6" in upper or "IPV6" in upper:
        return "IPv6"
    if "IP" in upper:
        return "IP"
    return "OTHER"


def _parse_length(line: str) -> int:
    match = _LENGTH_RE.search(line)
    if match:
        return int(match.group(1))
    match = _LEN_EQ_RE.search(line)
    if match:
        return int(match.group(1))
    return 0


def _normalize_mac(mac: str) -> str:
    mac = mac.strip().lower().replace("-", ":")
    parts = [p.zfill(2) for p in mac.split(":") if p]
    return ":".join(parts)


def _candidate_interfaces(selected_interface: str) -> List[str]:
    ordered: List[str] = []
    preferred: List[str] = []
    secondary: List[str] = []
    seen: set[str] = set()

    def _add(name: str) -> None:
        iface = (name or "").strip()
        if not iface or iface in seen:
            return
        ordered.append(iface)
        seen.add(iface)

    _add(selected_interface)
    for name, stats in psutil.net_if_stats().items():
        if not stats.isup:
            continue
        low = name.lower()
        if low.startswith("lo"):
            continue
        if name in seen:
            continue
        if any(low.startswith(prefix) for prefix in _VIRTUAL_HINTS):
            secondary.append(name)
        elif any(low.startswith(prefix) for prefix in _PHYSICAL_HINTS):
            preferred.append(name)
        else:
            secondary.append(name)

    for iface in sorted(preferred, key=_iface_priority):
        _add(iface)
        if len(ordered) >= _MAX_FALLBACK_INTERFACES:
            return ordered
    for iface in sorted(secondary, key=_iface_priority):
        _add(iface)
        if len(ordered) >= _MAX_FALLBACK_INTERFACES:
            return ordered
    return ordered


def _capture_lines(output: Optional[str]) -> List[str]:
    if not output:
        return []
    return [line for line in output.splitlines() if line.strip()]


def _summarize_target_lines(
    lines: List[str],
    target_ip: str,
    target_mac: str,
    broad_mode: bool,
) -> Tuple[int, int, Dict[str, int]]:
    packets = 0
    bytes_total = 0
    proto_counts: Dict[str, int] = {}
    target_mac_norm = _normalize_mac(target_mac) if target_mac else ""

    for line in lines:
        length = 0
        proto = "OTHER"
        include = True

        if "\t" in line:
            parts = [p.strip() for p in line.split("\t")]
            try:
                length = int(parts[0]) if parts and parts[0] else 0
            except ValueError:
                length = 0
            proto = parts[1] if len(parts) > 1 and parts[1] else "OTHER"
            if broad_mode:
                src_ip = parts[2] if len(parts) > 2 else ""
                dst_ip = parts[3] if len(parts) > 3 else ""
                src_mac = _normalize_mac(parts[4]) if len(parts) > 4 and parts[4] else ""
                dst_mac = _normalize_mac(parts[5]) if len(parts) > 5 and parts[5] else ""
                include = target_ip in (src_ip, dst_ip)
                if not include and target_mac_norm:
                    include = target_mac_norm in (src_mac, dst_mac)
        else:
            length = _parse_length(line)
            proto = _classify_protocol(line)
            if broad_mode:
                ips = _IPV4_RE.findall(line)
                include = target_ip in ips
                if not include and target_mac_norm:
                    include = target_mac_norm in line.lower().replace("-", ":")

        if not include:
            continue
        packets += 1
        bytes_total += length
        proto_counts[proto] = proto_counts.get(proto, 0) + 1

    return packets, bytes_total, proto_counts


def analyze_traffic(
    ip: str,
    interface: str,
    count: int = 20,
    duration_sec: float = 0.0,
    mac: Optional[str] = None,
) -> TrafficSummary:
    selected_interface = interface
    target_mac = _normalize_mac(mac) if mac else ""
    filters: List[Tuple[str, Optional[str], List[str], bool]] = []
    if target_mac:
        filters.append(
            (
                "mac",
                f"ether host {target_mac}",
                ["frame.len", "_ws.col.Protocol"],
                False,
            )
        )
    filters.append(("ip", f"host {ip}", ["frame.len", "_ws.col.Protocol"], False))
    filters.append(
        (
            "broad",
            None,
            ["frame.len", "_ws.col.Protocol", "ip.src", "ip.dst", "eth.src", "eth.dst"],
            True,
        )
    )

    attempts: List[CaptureAttempt] = []
    started_at = time.time()
    last_tool = ""
    fast_timeout = 4.0 if duration_sec <= 0 else max(2.0, min(6.0, duration_sec + 1.0))
    total_budget_sec = max(8.0, duration_sec + 10.0)

    for iface in _candidate_interfaces(selected_interface):
        for filter_label, bpf_filter, fields, broad_mode in filters:
            if time.time() - started_at >= total_budget_sec:
                break
            attempt_started = time.time()
            tool = ""
            attempt_timeout = fast_timeout
            if iface != selected_interface:
                attempt_timeout = max(2.0, min(attempt_timeout, 3.0))
            try:
                output, tool = capture_packets(
                    iface,
                    count=count,
                    bpf_filter=bpf_filter,
                    duration_sec=duration_sec,
                    timeout_sec=attempt_timeout,
                    fields_mode=True,
                    fields=fields,
                )
                lines = _capture_lines(output)
                packets, bytes_total, proto_counts = _summarize_target_lines(
                    lines=lines,
                    target_ip=ip,
                    target_mac=target_mac,
                    broad_mode=broad_mode,
                )
                error = ""
                if not lines:
                    error = "no_output"
                elif packets == 0:
                    error = "no_target_packets"
            except Exception as exc:  # pragma: no cover - defensive path
                lines = []
                packets = 0
                bytes_total = 0
                proto_counts = {}
                error = f"capture_error:{exc}"
            attempt_duration = max(0.001, time.time() - attempt_started)
            if tool:
                last_tool = tool
            attempts.append(
                CaptureAttempt(
                    interface=iface,
                    filter_label=filter_label,
                    tool=tool,
                    packets=packets,
                    duration_sec=attempt_duration,
                    error=error,
                )
            )
            if packets <= 0:
                continue

            total_duration = max(0.001, time.time() - started_at)
            protocols = sorted(proto_counts.items(), key=lambda x: x[1], reverse=True)
            bytes_per_sec = bytes_total / total_duration if bytes_total > 0 else None
            return TrafficSummary(
                ip=ip,
                interface=iface,
                packets=packets,
                bytes_total=bytes_total,
                duration_sec=total_duration,
                bytes_per_sec=bytes_per_sec,
                protocols=protocols,
                tool=tool or last_tool,
                selected_interface=selected_interface,
                captured_interface=iface,
                attempts=attempts,
            )
        if time.time() - started_at >= total_budget_sec:
            break

    total_duration = max(0.001, time.time() - started_at)
    return TrafficSummary(
        ip=ip,
        interface=selected_interface,
        packets=0,
        bytes_total=0,
        duration_sec=total_duration,
        bytes_per_sec=None,
        protocols=[],
        tool=last_tool,
        selected_interface=selected_interface,
        captured_interface="",
        attempts=attempts,
    )


def analyze_interface_traffic(
    interface: str,
    count: int = 200,
    duration_sec: float = 5.0,
) -> InterfaceTrafficSummary:
    fields = ["frame.len", "_ws.col.Protocol", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst"]
    start = time.time()
    output, tool = capture_packets(
        interface,
        count=count,
        bpf_filter=None,
        duration_sec=duration_sec,
        fields_mode=True,
        fields=fields,
    )
    duration = max(0.001, time.time() - start)
    if not output:
        return InterfaceTrafficSummary(
            interface=interface,
            packets=0,
            bytes_total=0,
            duration_sec=duration,
            bytes_per_sec=None,
            top_talkers=[],
            protocols=[],
            tool=tool,
        )

    lines = [line for line in output.splitlines() if line.strip()]
    packets = len(lines)
    bytes_total = 0
    proto_counts: Dict[str, int] = {}
    bytes_by_ip: Dict[str, int] = {}
    packets_by_ip: Dict[str, int] = {}

    for line in lines:
        length = 0
        proto = "OTHER"
        src = ""
        dst = ""

        if "\t" in line:
            parts = [p.strip() for p in line.split("\t")]
            try:
                length = int(parts[0]) if parts and parts[0] else 0
            except ValueError:
                length = 0
            proto = parts[1] if len(parts) > 1 and parts[1] else "OTHER"
            src = parts[2] if len(parts) > 2 else ""
            dst = parts[3] if len(parts) > 3 else ""
            if not src and len(parts) > 4:
                src = parts[4]
            if not dst and len(parts) > 5:
                dst = parts[5]
        else:
            length = _parse_length(line)
            proto = _classify_protocol(line)
            ips = _IPV4_RE.findall(line)
            if len(ips) >= 2:
                src, dst = ips[0], ips[1]

        bytes_total += length
        proto_counts[proto] = proto_counts.get(proto, 0) + 1

        for ip in (src, dst):
            if not ip:
                continue
            bytes_by_ip[ip] = bytes_by_ip.get(ip, 0) + length
            packets_by_ip[ip] = packets_by_ip.get(ip, 0) + 1

    bytes_per_sec = bytes_total / duration if bytes_total > 0 else None
    protocols = sorted(proto_counts.items(), key=lambda x: x[1], reverse=True)
    top_talkers = sorted(
        ((ip, bytes_by_ip[ip], packets_by_ip.get(ip, 0)) for ip in bytes_by_ip),
        key=lambda x: x[1],
        reverse=True,
    )

    return InterfaceTrafficSummary(
        interface=interface,
        packets=packets,
        bytes_total=bytes_total,
        duration_sec=duration,
        bytes_per_sec=bytes_per_sec,
        top_talkers=top_talkers[:10],
        protocols=protocols[:10],
        tool=tool,
    )
