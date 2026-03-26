from __future__ import annotations

from typing import List, Dict
from datetime import datetime

from netscope_core.models import Device
from netscope_core.history import load_last_changes
from netscope_core.monitoring.health import load_health_result


def _count_by(items: List[str]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for item in items:
        if not item:
            item = "неизвестно"
        counts[item] = counts.get(item, 0) + 1
    return dict(sorted(counts.items(), key=lambda x: (-x[1], x[0])))


def export_devices_html(devices: List[Device], path: str) -> None:
    total = len(devices)
    by_type = _count_by([d.device_type for d in devices])
    by_vendor = _count_by([d.vendor for d in devices])
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    changes = load_last_changes()
    health = load_health_result()

    def row(cells: List[str]) -> str:
        return "<tr>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>"

    max_type = max(by_type.values(), default=1)
    max_vendor = max(by_vendor.values(), default=1)
    type_rows = "".join(
        row(
            [
                k,
                str(v),
                f"<div style='background:#4a90e2;height:8px;width:{int(v/max_type*100)}%'></div>",
            ]
        )
        for k, v in by_type.items()
    )
    vendor_rows = "".join(
        row(
            [
                k,
                str(v),
                f"<div style='background:#7ed321;height:8px;width:{int(v/max_vendor*100)}%'></div>",
            ]
        )
        for k, v in by_vendor.items()
    )

    device_rows = ""
    for idx, d in enumerate(devices, start=1):
        ports = ",".join(str(p.port) for p in d.open_ports) or "-"
        risks = ",".join(str(r.port) for r in d.risk_flags) or "-"
        device_rows += row(
            [
                str(idx),
                d.ip,
                d.device_name or d.hostname or "-",
                d.device_type or "-",
                d.vendor or "-",
                ports,
                risks,
                "да" if d.is_local else "-",
            ]
        )

    changes_rows = ""
    for ip in changes.get("new", []):
        changes_rows += row(["Новые устройства", ip])
    for ip in changes.get("removed", []):
        changes_rows += row(["Пропали", ip])
    for ip, old, new in changes.get("mac_changed", []):
        changes_rows += row(["MAC", f"{ip} {old} → {new}"])
    for ip, added, removed in changes.get("ports_changed", []):
        if added:
            changes_rows += row(["Порты +", f"{ip}: {', '.join(map(str, added))}"])
        if removed:
            changes_rows += row(["Порты -", f"{ip}: {', '.join(map(str, removed))}"])
    for ip, old, new in changes.get("type_changed", []):
        changes_rows += row(["Тип", f"{ip} {old} → {new}"])

    health_rows = ""
    if health:
        gw = health.get("gateway_ip", "")
        gw_lat = health.get("gateway_latency_ms")
        if gw:
            health_rows += row(
                ["Шлюз", f"{gw} ({gw_lat} мс)" if gw_lat is not None else gw]
            )
        dns_ok = health.get("dns_ok", False)
        dns_ip = health.get("dns_resolved_ip", "")
        health_rows += row(["DNS", "OK" if dns_ok else "Ошибка", dns_ip])
        internet_ip = health.get("internet_ip", "")
        internet_lat = health.get("internet_latency_ms")
        if internet_ip:
            health_rows += row(
                [
                    "Интернет",
                    f"{internet_ip} ({internet_lat} мс)"
                    if internet_lat is not None
                    else internet_ip,
                ]
            )
        errors = "; ".join(health.get("errors", []))
        if errors:
            health_rows += row(["Проблемы", errors])

    html = f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8" />
  <title>NetScope — Отчет</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 24px; }}
    h1, h2 {{ margin: 0 0 12px; }}
    .meta {{ color: #666; margin-bottom: 16px; }}
    table {{ border-collapse: collapse; width: 100%; margin-bottom: 20px; }}
    th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
    th {{ background: #f5f5f5; }}
    .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }}
  </style>
</head>
<body>
  <h1>NetScope — Отчет</h1>
  <div class="meta">Сформировано: {generated} · Устройств: {total}</div>

  <div class="grid">
    <div>
      <h2>Типы устройств</h2>
      <table>
        <thead><tr><th>Тип</th><th>Кол-во</th><th>Доля</th></tr></thead>
        <tbody>{type_rows}</tbody>
      </table>
    </div>
    <div>
      <h2>Производители</h2>
      <table>
        <thead><tr><th>Производитель</th><th>Кол-во</th><th>Доля</th></tr></thead>
        <tbody>{vendor_rows}</tbody>
      </table>
    </div>
  </div>

  <div class="grid">
    <div>
      <h2>Изменения</h2>
      <table>
        <thead><tr><th>Событие</th><th>Детали</th></tr></thead>
        <tbody>{changes_rows or '<tr><td>Нет</td><td>-</td></tr>'}</tbody>
      </table>
    </div>
    <div>
      <h2>Health‑check</h2>
      <table>
        <thead><tr><th>Параметр</th><th>Значение</th></tr></thead>
        <tbody>{health_rows or '<tr><td>Нет данных</td><td>-</td></tr>'}</tbody>
      </table>
    </div>
  </div>

  <h2>Список устройств</h2>
  <table>
    <thead>
      <tr>
        <th>№</th><th>IP</th><th>Имя</th><th>Тип</th><th>Производитель</th>
        <th>Порты</th><th>Риск</th><th>Лок.</th>
      </tr>
    </thead>
    <tbody>{device_rows}</tbody>
  </table>
</body>
</html>
"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
