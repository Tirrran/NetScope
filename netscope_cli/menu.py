from __future__ import annotations

from typing import Optional
import os

from netscope_core.config import load_config
from netscope_cli.commands import (
    CliState,
    get_selected_devices,
    merge_devices,
    run_discovery,
    run_export,
    run_identification,
    run_interface_monitor,
    run_target_monitor,
    run_traffic_analysis,
    select_devices,
    sort_devices_local_first,
)
from netscope_cli.render import render_devices, render_interface_rate, render_monitor_result
from netscope_cli.render import render_traffic_summary
import psutil


def _default_config_path() -> str:
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    return os.path.join(base, "configs", "default.json")


def _ask(prompt: str, default: Optional[str] = None) -> str:
    if default:
        prompt = f"{prompt} [{default}]: "
    else:
        prompt = f"{prompt}: "
    value = input(prompt).strip()
    return value or (default or "")


def _ask_choice(prompt: str, choices: dict[str, str], default: str) -> str:
    labels = " / ".join(f"{key}) {label}" for key, label in choices.items())
    value = input(f"{prompt} ({labels}) [{default}]: ").strip()
    return value if value in choices else default


def _list_interfaces() -> list[str]:
    names = []
    for name, stats in psutil.net_if_stats().items():
        if not stats.isup:
            continue
        if name.lower().startswith("lo"):
            continue
        names.append(name)
    return names


def _select_single_device(state: CliState, devices) -> Optional[object]:
    if not devices:
        print("Список устройств пуст.")
        return None
    ordered = sort_devices_local_first(list(devices))
    print(render_devices(ordered))
    while True:
        selection = _ask(
            "Выберите устройство (номер или IP, Enter = пропустить)",
            "",
        )
        if not selection:
            return None
        selected = select_devices(state, selection, ordered)
        if len(selected) == 1:
            return selected[0]
        if len(selected) == 0:
            print("Ничего не выбрано.")
        else:
            print("Пожалуйста, выберите только одно устройство.")


def _device_actions(device, cfg) -> None:
    while True:
        name = device.device_name or device.hostname or device.ip
        print(f"\nУстройство: {name} ({device.ip})")
        if device.device_type:
            print(f"Тип: {device.device_type}")
        if device.is_local:
            print("1) Анализ потребления трафика (интерфейс)")
            print("2) Проверка доступности (ping)")
            print("0) Назад")
            choice = input("Выберите действие: ").strip()
            if choice == "1":
                interfaces = _list_interfaces()
                default_iface = interfaces[0] if interfaces else ""
                hint = f"Интерфейс (пусто = все; доступные: {', '.join(interfaces)})"
                iface = _ask(hint, default_iface if default_iface else "")
                interval = float(cfg["monitoring"]["iface_interval_sec"])
                try:
                    rate = run_interface_monitor(iface if iface else None, interval)
                    print(render_interface_rate(rate))
                except Exception as exc:
                    print(f"Мониторинг не удался: {exc}")
            elif choice == "2":
                count = int(cfg["monitoring"]["target_ping_count"])
                timeout = float(cfg["monitoring"]["target_ping_timeout_sec"])
                result = run_target_monitor(device.ip, count, timeout)
                print(render_monitor_result(result))
            elif choice == "0":
                break
            else:
                print("Неизвестный пункт меню")
        else:
            print("1) Анализ потребления трафика (pcap)")
            print("2) Проверка доступности (ping)")
            print("0) Назад")
            choice = input("Выберите действие: ").strip()
            if choice == "1":
                interfaces = _list_interfaces()
                default_iface = interfaces[0] if interfaces else ""
                hint = f"Интерфейс (например: eth0, wlan0; доступные: {', '.join(interfaces)})"
                iface = _ask(hint, default_iface if default_iface else "")
                if not iface:
                    print("Нужен интерфейс для захвата пакетов.")
                    continue
                count = int(_ask("Сколько пакетов захватить", "20"))
                summary = run_traffic_analysis(device.ip, iface, count)
                if summary.packets == 0:
                    print("Нет данных. Проверьте права, интерфейс и наличие tcpdump/tshark.")
                else:
                    print(render_traffic_summary(summary))
            elif choice == "2":
                count = int(cfg["monitoring"]["target_ping_count"])
                timeout = float(cfg["monitoring"]["target_ping_timeout_sec"])
                result = run_target_monitor(device.ip, count, timeout)
                print(render_monitor_result(result))
            elif choice == "0":
                break
            else:
                print("Неизвестный пункт меню")


def run_menu() -> None:
    state = CliState()
    config_path = _default_config_path()
    cfg = load_config(config_path)

    while True:
        print("\nNetScope — анализ сети (CLI)")
        print("1) Быстрый поиск устройств")
        print("2) Выбрать устройства")
        print("3) Подробный анализ выбранных")
        print("4) Мониторинг сети (трафик)")
        print("5) Экспорт результатов")
        print("0) Выход")

        choice = input("Выберите действие: ").strip()
        if choice == "1":
            cidr = _ask("Подсеть (CIDR или 'auto')", cfg["discovery"]["scan_subnet"])
            mode = _ask_choice(
                "Режим сканирования",
                {"1": "быстрый", "2": "расширенный"},
                default="1",
            )
            use_tcp_probe = mode == "2"
            use_external = mode == "2"
            try:
                devices = run_discovery(
                    state,
                    config_path,
                    cidr if cidr else None,
                    use_tcp_probe,
                    use_external,
                )
                print(render_devices(devices))
                print(f"Выбрано устройств: {len(state.selected_ips)}")
            except Exception as exc:
                print(f"Сканирование не удалось: {exc}")
        elif choice == "2":
            if not state.devices:
                print("Сначала выполните поиск устройств.")
                continue
            print(render_devices(state.devices))
            selection = _ask(
                "Выбор (пример: 1,3-5 | all | local | 192.168.1.10)",
                "all",
            )
            selected = select_devices(state, selection)
            print(f"Выбрано устройств: {len(selected)}")
        elif choice == "3":
            if not state.devices:
                print("Сначала выполните поиск устройств.")
                continue
            selected = get_selected_devices(state)
            if not selected:
                print("Не выбрано ни одного устройства.")
                continue
            updated = run_identification(state, config_path, selected)
            merge_devices(state, updated)
            device = _select_single_device(state, updated)
            if device:
                _device_actions(device, cfg)
        elif choice == "4":
            iface = _ask("Интерфейс (пусто = все)", "")
            interval = float(cfg["monitoring"]["iface_interval_sec"])
            try:
                rate = run_interface_monitor(iface if iface else None, interval)
                print(render_interface_rate(rate))
            except Exception as exc:
                print(f"Мониторинг не удался: {exc}")
        elif choice == "5":
            if not state.devices:
                print("Нечего экспортировать. Сначала выполните поиск или анализ.")
                continue
            path = _ask(
                "Файл экспорта (.json/.csv/.html/.pdf)", "netscope_report.pdf"
            )
            try:
                run_export(get_selected_devices(state), path)
                print(f"Экспортировано в {path}")
            except Exception as exc:
                print(f"Экспорт не удался: {exc}")
        elif choice == "0":
            break
        else:
            print("Неизвестный пункт меню")
