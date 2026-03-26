from __future__ import annotations

from typing import Any, Dict
import copy
import json
import os


DEFAULT_SETTINGS: Dict[str, Any] = {
    "cidr": "",
    "profile": "fast",
    "language": "ru",
    "theme": "system",
    "scale": 100,
    "traffic_speed_unit": "B/s",
    "show_admin_button": False,
    "notify": {
        "local_enabled": True,
        "telegram_enabled": False,
        "telegram_token": "",
        "telegram_chat_id": "",
    },
    "scheduler": {
        "enabled": False,
        "interval_min": 15,
    },
    "alerts": {
        "enabled": True,
        "new": True,
        "removed": True,
        "mac_change": True,
        "ports_change": True,
        "type_change": False,
        "risk_ports": True,
        "unknown_device": True,
        "blacklist": True,
    },
    "access_lists": {
        "whitelist": [],
        "blacklist": [],
    },
    "reports": {
        "auto_after_scan": False,
        "dir": "",
    },
}


def default_settings_path() -> str:
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    return os.path.join(base, "data", "settings.json")


def _deep_merge(base: Dict[str, Any], extra: Dict[str, Any]) -> Dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_settings(path: str | None = None) -> Dict[str, Any]:
    path = path or default_settings_path()
    if not os.path.exists(path):
        return copy.deepcopy(DEFAULT_SETTINGS)
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return _deep_merge(DEFAULT_SETTINGS, data)
    except Exception:
        pass
    return copy.deepcopy(DEFAULT_SETTINGS)


def save_settings(settings: Dict[str, Any], path: str | None = None) -> None:
    path = path or default_settings_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(settings, f, indent=2)
