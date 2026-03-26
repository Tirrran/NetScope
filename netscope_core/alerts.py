from __future__ import annotations

from typing import Dict, Iterable, List, Sequence
import re

from netscope_core.models import Device

_GENERIC_TYPES = {
    "",
    "-",
    "устройство",
    "неизвестное устройство",
    "клиентское устройство",
    "client device",
    "unknown device",
}


def _norm(value: str) -> str:
    return (value or "").strip().lower()


def normalize_items(values: Iterable[str]) -> List[str]:
    cleaned: List[str] = []
    seen: set[str] = set()
    for raw in values:
        value = _norm(raw)
        if not value or value in seen:
            continue
        seen.add(value)
        cleaned.append(value)
    return cleaned


def parse_list_text(text: str) -> List[str]:
    tokens = re.split(r"[\n,;]+", text or "")
    return normalize_items(tokens)


def _device_fields(device: Device) -> List[str]:
    fields = [
        device.ip,
        device.mac,
        device.hostname,
        device.device_name,
        device.vendor,
        device.device_type,
        device.os_name,
    ]
    return [field for field in fields if field]


def device_matches_token(device: Device, token: str) -> bool:
    t = _norm(token)
    if not t:
        return False
    mac = _norm(device.mac).replace("-", ":")
    if t == _norm(device.ip):
        return True
    if mac and t.replace("-", ":") == mac:
        return True
    for field in _device_fields(device):
        value = _norm(field)
        if not value:
            continue
        if t == value or t in value:
            return True
    return False


def device_matches_any(device: Device, tokens: Sequence[str]) -> bool:
    return any(device_matches_token(device, token) for token in tokens)


def evaluate_alerts(
    devices: Sequence[Device],
    changes: Dict[str, List],
    rules: Dict[str, bool],
    whitelist: Sequence[str],
    blacklist: Sequence[str],
    lang: str = "ru",
) -> List[str]:
    if not rules.get("enabled", True):
        return []

    ru = not str(lang).lower().startswith("en")
    whitelist_norm = normalize_items(whitelist)
    blacklist_norm = normalize_items(blacklist)
    by_ip = {device.ip: device for device in devices}
    alerts: List[str] = []

    def msg(ru_text: str, en_text: str) -> str:
        return ru_text if ru else en_text

    if rules.get("new", True):
        for ip in changes.get("new", []):
            if whitelist_norm and ip and ip not in by_ip:
                continue
            if whitelist_norm and ip and ip in by_ip and device_matches_any(by_ip[ip], whitelist_norm):
                continue
            alerts.append(msg(f"Новое устройство: {ip}", f"New device: {ip}"))

    if rules.get("removed", True):
        for ip in changes.get("removed", []):
            alerts.append(msg(f"Устройство пропало: {ip}", f"Device removed: {ip}"))

    if rules.get("mac_change", True):
        for ip, old, new in changes.get("mac_changed", []):
            alerts.append(msg(f"Смена MAC: {ip} {old} -> {new}", f"MAC changed: {ip} {old} -> {new}"))

    if rules.get("ports_change", True):
        for ip, added, removed in changes.get("ports_changed", []):
            if added:
                alerts.append(
                    msg(
                        f"Открылись новые порты {ip}: {','.join(map(str, added))}",
                        f"New open ports on {ip}: {','.join(map(str, added))}",
                    )
                )
            if removed:
                alerts.append(
                    msg(
                        f"Порты закрылись {ip}: {','.join(map(str, removed))}",
                        f"Ports closed on {ip}: {','.join(map(str, removed))}",
                    )
                )

    if rules.get("type_change", False):
        for ip, old, new in changes.get("type_changed", []):
            alerts.append(msg(f"Смена типа {ip}: {old} -> {new}", f"Type changed {ip}: {old} -> {new}"))

    if rules.get("risk_ports", True):
        for device in devices:
            if not device.risk_flags:
                continue
            if whitelist_norm and device_matches_any(device, whitelist_norm):
                continue
            ports = ",".join(str(flag.port) for flag in device.risk_flags)
            alerts.append(
                msg(
                    f"Рисковые порты на {device.ip}: {ports}",
                    f"Risk ports on {device.ip}: {ports}",
                )
            )

    if rules.get("unknown_device", True):
        for device in devices:
            dtype = _norm(device.device_type)
            if dtype not in _GENERIC_TYPES:
                continue
            if whitelist_norm and device_matches_any(device, whitelist_norm):
                continue
            alerts.append(
                msg(
                    f"Неопределённое устройство: {device.ip}",
                    f"Unidentified device: {device.ip}",
                )
            )

    if rules.get("blacklist", True) and blacklist_norm:
        for device in devices:
            if device_matches_any(device, blacklist_norm):
                alerts.append(
                    msg(
                        f"BLACKLIST совпадение: {device.ip}",
                        f"BLACKLIST match: {device.ip}",
                    )
                )

    # Deduplicate while preserving order.
    unique: List[str] = []
    seen: set[str] = set()
    for item in alerts:
        if item in seen:
            continue
        seen.add(item)
        unique.append(item)
    return unique
