from __future__ import annotations

import socket
from typing import Optional

from netscope_core.discovery.ping_sweep import ping_once
from netscope_core.discovery.utils import get_default_gateway
from netscope_core.models import HealthCheckResult
import json
import os
import time


def _safe_resolve(hostname: str) -> Optional[str]:
    try:
        return socket.gethostbyname(hostname)
    except Exception:
        return None


def health_check(
    dns_host: str = "example.com",
    internet_ip: str = "1.1.1.1",
    ping_timeout_sec: float = 1.0,
) -> HealthCheckResult:
    result = HealthCheckResult()

    gateway_ip = get_default_gateway()
    if gateway_ip:
        ok, latency = ping_once(gateway_ip, ping_timeout_sec)
        if ok:
            result.gateway_ip = gateway_ip
            result.gateway_latency_ms = latency
        else:
            result.gateway_ip = gateway_ip
            result.errors.append("Шлюз недоступен")
    else:
        result.errors.append("Шлюз не найден")

    resolved = _safe_resolve(dns_host)
    if resolved:
        result.dns_ok = True
        result.dns_resolved_ip = resolved
    else:
        result.errors.append("DNS не отвечает")

    ok, latency = ping_once(internet_ip, ping_timeout_sec)
    if ok:
        result.internet_ip = internet_ip
        result.internet_latency_ms = latency
    else:
        result.internet_ip = internet_ip
        result.errors.append("Интернет недоступен")

    return result


def default_health_path() -> str:
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    return os.path.join(base, "data", "health_last.json")


def save_health_result(result: HealthCheckResult, path: str | None = None) -> None:
    path = path or default_health_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    payload = {
        "timestamp": time.time(),
        "gateway_ip": result.gateway_ip,
        "gateway_latency_ms": result.gateway_latency_ms,
        "dns_ok": result.dns_ok,
        "dns_resolved_ip": result.dns_resolved_ip,
        "internet_ip": result.internet_ip,
        "internet_latency_ms": result.internet_latency_ms,
        "errors": result.errors,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def load_health_result(path: str | None = None) -> dict:
    path = path or default_health_path()
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except Exception:
        return {}
    return {}
