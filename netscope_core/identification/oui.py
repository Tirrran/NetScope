from __future__ import annotations

from typing import Dict
import csv
import os

_OUI_CACHE: Dict[str, str] = {}


def _default_oui_path() -> str:
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    return os.path.join(base, "data", "oui_db.csv")


def load_oui_db(path: str | None = None) -> Dict[str, str]:
    global _OUI_CACHE
    if _OUI_CACHE:
        return _OUI_CACHE
    path = path or _default_oui_path()
    if not os.path.exists(path):
        _OUI_CACHE = {}
        return _OUI_CACHE
    with open(path, "r", newline="") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row or row[0].startswith("#"):
                continue
            if row[0].lower() == "oui":
                continue
            oui = row[0].strip().upper().replace(":", "").replace("-", "")
            vendor = row[1].strip() if len(row) > 1 else ""
            if oui:
                _OUI_CACHE[oui] = vendor
    return _OUI_CACHE


def lookup_vendor(mac: str) -> str:
    if not mac:
        return ""
    oui = mac.upper().replace(":", "").replace("-", "")[:6]
    db = load_oui_db()
    return db.get(oui, "")
