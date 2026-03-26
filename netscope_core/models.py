from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple


@dataclass
class PortInfo:
    port: int
    open: bool
    service: str = ""
    risk: bool = False


@dataclass
class RiskFlag:
    port: int
    label: str
    severity: str = "medium"


@dataclass
class Device:
    ip: str
    mac: str = ""
    vendor: str = ""
    hostname: str = ""
    device_type: str = ""
    device_name: str = ""
    os_name: str = ""
    open_ports: List[PortInfo] = field(default_factory=list)
    risk_flags: List[RiskFlag] = field(default_factory=list)
    roles: List[str] = field(default_factory=list)
    alive: Optional[bool] = None
    latency_ms: Optional[float] = None
    is_local: bool = False
    is_gateway: bool = False


@dataclass
class InterfaceSample:
    timestamp: float
    bytes_sent: int
    bytes_recv: int
    packets_sent: int
    packets_recv: int
    errin: int
    errout: int
    dropin: int
    dropout: int


@dataclass
class InterfaceRate:
    interval_sec: float
    bytes_sent_per_sec: float
    bytes_recv_per_sec: float
    packets_sent_per_sec: float
    packets_recv_per_sec: float
    bytes_sent_delta: int
    bytes_recv_delta: int
    packets_sent_delta: int
    packets_recv_delta: int


@dataclass
class MonitorResult:
    ip: str
    samples: List[Tuple[float, Optional[float]]]
    packet_loss: float
    avg_latency_ms: Optional[float]
    mac_changes: List[Tuple[float, str, str]]


@dataclass
class CaptureAttempt:
    interface: str
    filter_label: str
    tool: str
    packets: int
    duration_sec: float
    error: str = ""


@dataclass
class TrafficSummary:
    ip: str
    interface: str
    packets: int
    bytes_total: int
    duration_sec: float
    bytes_per_sec: Optional[float]
    protocols: List[Tuple[str, int]]
    tool: str = ""
    selected_interface: str = ""
    captured_interface: str = ""
    attempts: List[CaptureAttempt] = field(default_factory=list)


@dataclass
class InterfaceTrafficSummary:
    interface: str
    packets: int
    bytes_total: int
    duration_sec: float
    bytes_per_sec: Optional[float]
    top_talkers: List[Tuple[str, int, int]]
    protocols: List[Tuple[str, int]]
    tool: str = ""


@dataclass
class HealthCheckResult:
    gateway_ip: str = ""
    gateway_latency_ms: Optional[float] = None
    dns_ok: bool = False
    dns_resolved_ip: str = ""
    internet_ip: str = ""
    internet_latency_ms: Optional[float] = None
    errors: List[str] = field(default_factory=list)
