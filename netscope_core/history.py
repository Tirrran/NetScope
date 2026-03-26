from __future__ import annotations

from typing import Dict, List, Tuple
import json
import os
import time

from netscope_core.models import Device


def default_history_path() -> str:
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    return os.path.join(base, "data", "history.json")


def default_history_changes_path() -> str:
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    return os.path.join(base, "data", "history_last.json")


def snapshot_devices(devices: List[Device]) -> Dict[str, dict]:
    snapshot: Dict[str, dict] = {}
    ts = time.time()
    for dev in devices:
        snapshot[dev.ip] = {
            "ip": dev.ip,
            "mac": dev.mac,
            "hostname": dev.hostname,
            "vendor": dev.vendor,
            "device_type": dev.device_type,
            "open_ports": [p.port for p in dev.open_ports],
            "timestamp": ts,
        }
    return snapshot


def load_history(path: str | None = None) -> Dict[str, dict]:
    path = path or default_history_path()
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


def save_history(snapshot: Dict[str, dict], path: str | None = None) -> None:
    path = path or default_history_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=2)


def save_last_changes(changes: Dict[str, List], path: str | None = None) -> None:
    path = path or default_history_changes_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(changes, f, indent=2)


def load_last_changes(path: str | None = None) -> Dict[str, List]:
    path = path or default_history_changes_path()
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


def diff_history(
    prev: Dict[str, dict], curr: Dict[str, dict]
) -> Dict[str, List]:
    prev_ips = set(prev.keys())
    curr_ips = set(curr.keys())

    new_ips = sorted(curr_ips - prev_ips)
    removed_ips = sorted(prev_ips - curr_ips)
    shared_ips = prev_ips & curr_ips

    mac_changed: List[Tuple[str, str, str]] = []
    ports_changed: List[Tuple[str, List[int], List[int]]] = []
    type_changed: List[Tuple[str, str, str]] = []

    for ip in sorted(shared_ips):
        prev_rec = prev.get(ip, {})
        curr_rec = curr.get(ip, {})
        prev_mac = prev_rec.get("mac", "")
        curr_mac = curr_rec.get("mac", "")
        if prev_mac and curr_mac and prev_mac != curr_mac:
            mac_changed.append((ip, prev_mac, curr_mac))

        prev_ports = set(prev_rec.get("open_ports", []) or [])
        curr_ports = set(curr_rec.get("open_ports", []) or [])
        added = sorted(curr_ports - prev_ports)
        removed = sorted(prev_ports - curr_ports)
        if added or removed:
            ports_changed.append((ip, added, removed))

        prev_type = prev_rec.get("device_type", "")
        curr_type = curr_rec.get("device_type", "")
        if prev_type and curr_type and prev_type != curr_type:
            type_changed.append((ip, prev_type, curr_type))

    return {
        "new": new_ips,
        "removed": removed_ips,
        "mac_changed": mac_changed,
        "ports_changed": ports_changed,
        "type_changed": type_changed,
    }
