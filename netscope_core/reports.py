from __future__ import annotations

from typing import Dict, List, Sequence
from datetime import datetime, timezone
import json
import os

from netscope_core.models import Device


def default_reports_dir() -> str:
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    return os.path.join(base, "data", "reports")


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _safe_ts() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def _device_row(device: Device) -> Dict[str, object]:
    return {
        "ip": device.ip,
        "mac": device.mac,
        "hostname": device.hostname,
        "name": device.device_name,
        "type": device.device_type,
        "vendor": device.vendor,
        "os": device.os_name,
        "ports": [port.port for port in device.open_ports],
        "risk_ports": [flag.port for flag in device.risk_flags],
        "is_local": bool(device.is_local),
        "is_gateway": bool(device.is_gateway),
    }


def _build_summary(devices: Sequence[Device], alerts: Sequence[str]) -> Dict[str, int]:
    return {
        "devices_total": len(devices),
        "with_type": sum(1 for device in devices if device.device_type),
        "with_vendor": sum(1 for device in devices if device.vendor),
        "with_risks": sum(1 for device in devices if device.risk_flags),
        "local_nodes": sum(1 for device in devices if device.is_local),
        "gateways": sum(1 for device in devices if device.is_gateway),
        "alerts_total": len(alerts),
    }


def _build_text_report(payload: Dict[str, object], lang: str = "ru") -> str:
    ru = not str(lang).lower().startswith("en")
    summary = payload.get("summary", {})
    devices = payload.get("devices", [])
    alerts = payload.get("alerts", [])
    changes = payload.get("changes", {})
    cidr = payload.get("cidr", "-")
    profile = payload.get("profile", "-")
    reason = payload.get("reason", "-")

    if ru:
        lines = [
            "NetScope отчет",
            f"Время (UTC): {payload.get('generated_at', '-')}",
            f"Причина: {reason}",
            f"CIDR: {cidr}",
            f"Профиль: {profile}",
            "",
            "Сводка:",
            f"- Устройств: {summary.get('devices_total', 0)}",
            f"- С типом: {summary.get('with_type', 0)}",
            f"- С вендором: {summary.get('with_vendor', 0)}",
            f"- С рисками: {summary.get('with_risks', 0)}",
            f"- Локальных: {summary.get('local_nodes', 0)}",
            f"- Шлюзов: {summary.get('gateways', 0)}",
            f"- Алертов: {summary.get('alerts_total', 0)}",
            "",
            "Изменения сети:",
            f"- Новые: {len(changes.get('new', []))}",
            f"- Пропали: {len(changes.get('removed', []))}",
            f"- MAC изменён: {len(changes.get('mac_changed', []))}",
            f"- Порты изменены: {len(changes.get('ports_changed', []))}",
            f"- Тип изменён: {len(changes.get('type_changed', []))}",
            "",
            "Алерты:",
        ]
    else:
        lines = [
            "NetScope report",
            f"Time (UTC): {payload.get('generated_at', '-')}",
            f"Reason: {reason}",
            f"CIDR: {cidr}",
            f"Profile: {profile}",
            "",
            "Summary:",
            f"- Devices: {summary.get('devices_total', 0)}",
            f"- With type: {summary.get('with_type', 0)}",
            f"- With vendor: {summary.get('with_vendor', 0)}",
            f"- With risks: {summary.get('with_risks', 0)}",
            f"- Local nodes: {summary.get('local_nodes', 0)}",
            f"- Gateways: {summary.get('gateways', 0)}",
            f"- Alerts: {summary.get('alerts_total', 0)}",
            "",
            "Network changes:",
            f"- New: {len(changes.get('new', []))}",
            f"- Removed: {len(changes.get('removed', []))}",
            f"- MAC changed: {len(changes.get('mac_changed', []))}",
            f"- Ports changed: {len(changes.get('ports_changed', []))}",
            f"- Type changed: {len(changes.get('type_changed', []))}",
            "",
            "Alerts:",
        ]

    if alerts:
        lines.extend(f"- {item}" for item in alerts)
    else:
        lines.append("- none" if not ru else "- нет")

    lines.append("")
    lines.append("Devices:")
    for item in devices:
        ports = ",".join(str(port) for port in item.get("ports", [])) or "-"
        risk_ports = ",".join(str(port) for port in item.get("risk_ports", [])) or "-"
        lines.append(
            f"- {item.get('ip', '-')}: {item.get('name') or item.get('hostname') or '-'} | "
            f"{item.get('type') or '-'} | {item.get('vendor') or '-'} | "
            f"ports:{ports} | risk:{risk_ports}"
        )
    return "\n".join(lines)


def generate_report(
    devices: Sequence[Device],
    changes: Dict[str, List] | None = None,
    alerts: Sequence[str] | None = None,
    cidr: str = "",
    profile: str = "",
    reason: str = "manual",
    reports_dir: str | None = None,
    lang: str = "ru",
) -> Dict[str, str]:
    reports_dir = reports_dir or default_reports_dir()
    os.makedirs(reports_dir, exist_ok=True)
    alerts = list(alerts or [])
    changes = changes or {}

    payload: Dict[str, object] = {
        "generated_at": _now_utc_iso(),
        "reason": reason,
        "cidr": cidr,
        "profile": profile,
        "summary": _build_summary(devices, alerts),
        "changes": changes,
        "alerts": alerts,
        "devices": [_device_row(device) for device in devices],
    }

    stamp = _safe_ts()
    json_path = os.path.join(reports_dir, f"netscope_report_{stamp}.json")
    txt_path = os.path.join(reports_dir, f"netscope_report_{stamp}.txt")
    with open(json_path, "w", encoding="utf-8") as file:
        json.dump(payload, file, ensure_ascii=False, indent=2)
    with open(txt_path, "w", encoding="utf-8") as file:
        file.write(_build_text_report(payload, lang=lang))
    return {"json": json_path, "txt": txt_path}
