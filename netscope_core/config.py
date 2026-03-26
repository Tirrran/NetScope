from __future__ import annotations

from typing import Any, Dict
import copy
import json
import os


DEFAULT_CONFIG: Dict[str, Any] = {
    "discovery": {
        "ping_count": 1,
        "ping_timeout_sec": 1.0,
        "ping_concurrency": 128,
        "tcp_probe_ports": [80, 443, 22, 445, 3389],
        "tcp_timeout_sec": 0.5,
        "scan_subnet": "auto",
    },
    "identification": {
        "port_scan_ports": [
            21,
            22,
            23,
            25,
            53,
            67,
            68,
            80,
            110,
            139,
            143,
            161,
            1900,
            443,
            445,
            515,
            548,
            554,
            3306,
            3389,
            8080,
            9100,
            37777,
        ],
        "port_scan_timeout_sec": 0.6,
        "risk_ports": [21, 23, 139, 445, 3389],
        "use_nmap": True,
        "nmap_timeout_sec": 60.0,
    },
    "monitoring": {
        "iface_interval_sec": 1.0,
        "target_ping_count": 5,
        "target_ping_timeout_sec": 1.0,
    },
}


def load_config(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        return copy.deepcopy(DEFAULT_CONFIG)
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return copy.deepcopy(DEFAULT_CONFIG)
    if not isinstance(data, dict):
        return copy.deepcopy(DEFAULT_CONFIG)

    merged = copy.deepcopy(DEFAULT_CONFIG)
    for section, values in data.items():
        if isinstance(values, dict):
            section_defaults = merged.get(section, {}).copy()
            section_defaults.update(values)
            merged[section] = section_defaults
        else:
            merged[section] = values
    return merged
