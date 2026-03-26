from __future__ import annotations

from typing import Iterable, List, Sequence

from netscope_core.models import (
    Device,
    InterfaceRate,
    MonitorResult,
    TrafficSummary,
    InterfaceTrafficSummary,
    HealthCheckResult,
)


def _format_bytes(value: float) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    size = float(value)
    for unit in units:
        if size < 1024.0:
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} PB"


def _format_bps(bytes_per_sec: float) -> str:
    bits = bytes_per_sec * 8.0
    units = ["бит/с", "Кбит/с", "Мбит/с", "Гбит/с"]
    rate = bits
    for unit in units:
        if rate < 1000.0:
            return f"{rate:.1f} {unit}"
        rate /= 1000.0
    return f"{rate:.1f} Тбит/с"


def _format_speed(bytes_per_sec: float, speed_unit: str = "auto") -> str:
    mode = str(speed_unit or "auto").strip().upper()
    value = float(max(0.0, bytes_per_sec))
    if mode == "B/S":
        return f"{value:.1f} B/c"
    if mode == "KB/S":
        return f"{value / 1024.0:.2f} KB/c"
    if mode == "MB/S":
        return f"{value / (1024.0 * 1024.0):.2f} MB/c"
    if mode in {"MBIT/S", "MBPS"}:
        return f"{(value * 8.0) / 1_000_000.0:.2f} Мбит/с"
    return f"{value:.1f} B/c ({_format_bps(value)})"


def sparkline(values: List[float]) -> str:
    if not values:
        return ""
    chars = " .:-=+*#%@"
    min_v = min(values)
    max_v = max(values)
    if max_v == min_v:
        return chars[0] * len(values)
    scale = (len(chars) - 1) / (max_v - min_v)
    return "".join(chars[int((v - min_v) * scale)] for v in values)


def _format_table(headers: List[str], rows: List[List[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(cell))
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    sep = "  ".join("-" * widths[i] for i in range(len(headers)))
    body = ["  ".join(row[i].ljust(widths[i]) for i in range(len(headers))) for row in rows]
    return "\n".join([line, sep] + body)


def render_devices(devices: Sequence[Device]) -> str:
    headers = ["#", "IP", "Имя", "Тип", "Производитель", "Порты", "Риск", "Лок."]
    rows: List[List[str]] = []
    for idx, d in enumerate(devices, start=1):
        ports = ",".join(str(p.port) for p in d.open_ports) or "-"
        risks = ",".join(str(r.port) for r in d.risk_flags) or "-"
        name = d.device_name or d.hostname or "-"
        dtype = d.device_type or "-"
        local_mark = "да" if d.is_local else "-"
        rows.append([
            str(idx),
            d.ip,
            name,
            dtype,
            d.vendor or "-",
            ports,
            risks,
            local_mark,
        ])
    if not rows:
        return "Устройства не найдены."
    return _format_table(headers, rows)


def render_interface_rate(rate: InterfaceRate, speed_unit: str = "auto") -> str:
    return (
        f"Интервал: {rate.interval_sec:.2f} c\n"
        f"Отправка: {_format_bytes(rate.bytes_sent_delta)} "
        f"({_format_speed(rate.bytes_sent_per_sec, speed_unit)})\n"
        f"Загрузка: {_format_bytes(rate.bytes_recv_delta)} "
        f"({_format_speed(rate.bytes_recv_per_sec, speed_unit)})\n"
        f"Пакеты: TX {rate.packets_sent_delta} | RX {rate.packets_recv_delta}"
    )


def render_monitor_result(result: MonitorResult) -> str:
    lat = f"{result.avg_latency_ms:.2f} мс" if result.avg_latency_ms is not None else "н/д"
    summary = [
        f"Цель: {result.ip}",
        f"Потери: {result.packet_loss:.1f}%",
        f"Средняя задержка: {lat}",
    ]
    if result.mac_changes:
        summary.append("Изменения ARP:")
        for ts, old, new in result.mac_changes:
            summary.append(f"  - {ts:.0f}: {old} -> {new}")
    return "\n".join(summary)


def render_traffic_summary(summary: TrafficSummary, speed_unit: str = "auto") -> str:
    selected_iface = summary.selected_interface or summary.interface or "авто (все активные)"
    captured_iface = summary.captured_interface or summary.interface
    lines = [
        f"Выбранный интерфейс: {selected_iface or '-'}",
        f"Цель: {summary.ip}",
        f"Пакетов: {summary.packets}",
        f"Длительность: {summary.duration_sec:.2f} c",
    ]
    if captured_iface and captured_iface != selected_iface:
        lines.insert(1, f"Интерфейс захвата: {captured_iface}")
    if summary.bytes_total:
        lines.append(f"Объём: {_format_bytes(summary.bytes_total)}")
    if summary.bytes_per_sec:
        lines.append(
            f"Скорость: {_format_speed(summary.bytes_per_sec, speed_unit)}"
        )
    if summary.protocols:
        proto = ", ".join(f"{p}:{c}" for p, c in summary.protocols)
        lines.append(f"Протоколы: {proto}")
    if summary.tool:
        lines.append(f"Инструмент: {summary.tool}")
    return "\n".join(lines)


def render_interface_traffic_summary(
    summary: InterfaceTrafficSummary, speed_unit: str = "auto"
) -> str:
    lines = [
        f"Интерфейс: {summary.interface}",
        f"Пакетов: {summary.packets}",
        f"Длительность: {summary.duration_sec:.2f} c",
    ]
    if summary.bytes_total:
        lines.append(f"Объём: {_format_bytes(summary.bytes_total)}")
    if summary.bytes_per_sec:
        lines.append(
            f"Скорость: {_format_speed(summary.bytes_per_sec, speed_unit)}"
        )
    if summary.top_talkers:
        lines.append("Top talkers:")
        for ip, b, p in summary.top_talkers[:5]:
            lines.append(f"  - {ip}: {_format_bytes(b)} / {p} пак.")
    if summary.protocols:
        proto = ", ".join(f"{p}:{c}" for p, c in summary.protocols[:8])
        lines.append(f"Протоколы: {proto}")
    if summary.tool:
        lines.append(f"Инструмент: {summary.tool}")
    return "\n".join(lines)


def render_health_result(result: HealthCheckResult) -> str:
    lines = ["Health-check сети:"]
    if result.gateway_ip:
        lat = (
            f"{result.gateway_latency_ms:.2f} мс"
            if result.gateway_latency_ms is not None
            else "н/д"
        )
        lines.append(f"Шлюз: {result.gateway_ip} ({lat})")
    if result.dns_ok:
        lines.append(f"DNS: OK ({result.dns_resolved_ip})")
    else:
        lines.append("DNS: ошибка")
    if result.internet_ip:
        lat = (
            f"{result.internet_latency_ms:.2f} мс"
            if result.internet_latency_ms is not None
            else "н/д"
        )
        lines.append(f"Интернет: {result.internet_ip} ({lat})")
    if result.errors:
        lines.append("Проблемы: " + "; ".join(result.errors))
    return "\n".join(lines)
