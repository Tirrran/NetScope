from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import os
import platform
import shlex
import subprocess
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk, filedialog, messagebox, scrolledtext
from typing import Dict, List, Optional

import customtkinter as ctk
import psutil

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from netscope_core.adapters.os_commands import find_executable
from netscope_core.config import load_config
from netscope_core.history import (
    default_history_path,
    default_history_changes_path,
    diff_history,
    load_history,
    save_history,
    save_last_changes,
    snapshot_devices,
)
from netscope_core.notify import (
    notify_changes,
    send_message_notification,
    send_test_notification,
)
from netscope_core.alerts import evaluate_alerts, device_matches_any, parse_list_text
from netscope_core.reports import default_reports_dir, generate_report
from netscope_core.settings import (
    default_settings_path,
    load_settings,
    save_settings,
)
from netscope_core.identification import identify_device
from netscope_core.identification.device_type import guess_device_name, guess_device_type
from netscope_core.monitoring.health import save_health_result
from netscope_core.models import Device
from netscope_cli.commands import (
    CliState,
    merge_devices,
    run_discovery,
    run_export,
    run_interface_monitor,
    run_interface_traffic,
    run_health_check,
    run_target_monitor,
    run_traffic_analysis,
    sort_devices_local_first,
)
from netscope_cli.render import (
    render_interface_rate,
    render_interface_traffic_summary,
    render_health_result,
    render_monitor_result,
    render_traffic_summary,
    sparkline,
)


class NetScopeGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.state = CliState()
        self.config_path = self._default_config_path()
        self.cfg = load_config(self.config_path)
        self.history_path = default_history_path()
        self.history_changes_path = default_history_changes_path()
        self.settings_path = default_settings_path()
        self.app_settings = load_settings(self.settings_path)
        self.i18n = self._build_i18n()
        self.lang = self._normalize_lang(self.app_settings.get("language"))
        self.theme_name = self._normalize_theme(self.app_settings.get("theme"))
        self.scale_percent = self._normalize_scale(self.app_settings.get("scale"))
        self.traffic_speed_unit = self._normalize_speed_unit(
            self.app_settings.get("traffic_speed_unit")
        )
        self.profile_code = self._normalize_profile(self.app_settings.get("profile"))
        self.show_admin_button = True
        try:
            if self.theme_name == "system":
                ctk.set_appearance_mode("System")
            else:
                ctk.set_appearance_mode("Dark" if self.theme_name == "dark" else "Light")
        except Exception:
            pass
        self._tr_widgets: list[tuple[tk.Widget, str, str]] = []
        self._tr_tabs: list[tuple[tk.Widget, str]] = []
        self._cards: list[dict] = []
        self._ctk_widgets: list[tuple[object, str]] = []
        self._ctk_optionmenu_borders: list[ctk.CTkFrame] = []
        self.sort_state: dict[str, bool] = {}
        self.current_sort_col: Optional[str] = None
        self.current_sort_desc: bool = False
        self.header_labels: dict[str, str] = {}
        self.action_busy = False
        self.scan_in_progress = False
        self.scheduled_scan_id: Optional[str] = None
        self.last_changes: dict = {}
        self.last_alert_messages: set[str] = set()
        self.live_window: Optional[tk.Toplevel] = None
        self.live_device_ip: str = ""
        self.live_running = False
        self.live_after_id: Optional[str] = None
        self.live_poll_interval_ms = 2500
        self.live_last_iface = ""
        self.live_warned_no_pcap = False
        self.live_history_max_points = 40
        self.live_ping_history: list[Optional[float]] = []
        self.live_traffic_history: list[Optional[float]] = []
        self.live_views: Dict[str, dict] = {}
        self.bg_live_interval_sec = 3.0
        self.bg_live_thread: Optional[threading.Thread] = None
        self.bg_live_stop = threading.Event()
        self.bg_live_lock = threading.Lock()
        self.device_live_stats: Dict[str, dict] = {}
        self.bg_live_iface = ""
        self.bg_live_pcap_enabled = False
        self.bg_live_last_error = ""
        self.bg_iface_prev_totals: Dict[str, tuple[int, float]] = {}

        self.root.title(self._t("app_title"))
        try:
            self.root.protocol("WM_DELETE_WINDOW", self._on_app_close)
        except Exception:
            pass
        self._build_ui()
        self._apply_language()
        self._apply_theme()
        self._apply_scale()
        self._refresh_interfaces()
        self._check_tools()
        self._start_background_live_monitor()
        self._restart_scan_scheduler()

    def _default_config_path(self) -> str:
        base = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        return os.path.join(base, "configs", "default.json")

    def _build_i18n(self) -> dict:
        return {
            "ru": {
                "app_title": "NetScope — анализ сети",
                "tab_search": "Поиск и устройства",
                "tab_actions": "Действия",
                "tab_settings": "Настройки",
                "tab_help": "Справка",
                "tab_logs": "Логи",
                "label_cidr": "Подсеть (CIDR):",
                "label_profile": "Профиль:",
                "button_scan": "Поиск",
                "button_refresh_ifaces": "Обновить интерфейсы",
                "status_ready": "Готово",
                "status_scanning": "Сканирование...",
                "status_error": "Ошибка",
                "status_auto": "Автоанализ...",
                "status_auto_progress_fmt": "Автоанализ: {done}/{total}",
                "status_auto_done": "Автоанализ завершён",
                "status_found_fmt": "Найдено устройств: {count}",
                "status_action_health": "Выполняется: Health-check",
                "status_action_ping": "Выполняется: Ping",
                "status_action_iface": "Выполняется: Скорость интерфейса",
                "status_action_slice": "Выполняется: Срез трафика",
                "status_action_pcap": "Выполняется: PCAP анализ",
                "info_profile": "Быстрый: ARP + ping. Расширенный: TCP‑зондирование + nmap/arp-scan. Тихий: низкая параллельность, без активных зондов.",
                "devices_title": "Устройства",
                "devices_toggle_collapse": "Свернуть список",
                "devices_toggle_expand": "Развернуть список",
                "devices_hidden": "Список устройств скрыт",
                "button_export_selected": "Экспорт выбранных",
                "button_export_all": "Экспорт всех",
                "label_selected_count_fmt": "Выбрано: {count}",
                "col_idx": "№",
                "col_ip": "IP",
                "col_name": "Имя",
                "col_type": "Тип",
                "col_vendor": "Производитель",
                "col_local": "Лок.",
                "label_device": "Устройство:",
                "label_select_device": "Выберите устройство",
                "label_multiple_suffix": " (несколько)",
                "label_local_suffix": " (лок.)",
                "label_local_yes": "да",
                "health_title": "Health-check сети",
                "ping_title": "Проверка доступности (Ping)",
                "iface_title": "Локальный трафик (интерфейс)",
                "pcap_title": "PCAP трафик по IP",
                "results_title": "Результаты",
                "label_dns": "DNS",
                "label_internet_ip": "Интернет IP",
                "label_interface": "Интерфейс",
                "iface_universal": "Авто",
                "label_interval_sec": "Интервал, сек.",
                "label_packets": "Пакеты",
                "label_duration_sec": "Промежуток, сек.",
                "button_check": "Проверить",
                "button_speed": "Скорость",
                "button_slice": "Срез",
                "button_pcap": "PCAP",
                "button_device_live": "Свойства (Live)",
                "pcap_note": "Нужны tcpdump/tshark и права администратора",
                "pcap_status_fmt": "Права: {rights} | Интерфейс: {iface}",
                "pcap_status_rights_yes": "есть",
                "pcap_status_rights_no": "нет",
                "pcap_status_iface_up": "UP",
                "pcap_status_iface_down": "DOWN",
                "pcap_status_iface_unknown": "?",
                "pcap_status_iface_auto": "авто (все активные)",
                "pcap_status_iface_none": "не выбран",
                "settings_file_fmt": "Файл настроек: {path}",
                "settings_ui_title": "Интерфейс",
                "label_language": "Язык",
                "label_theme": "Тема",
                "label_scale": "Масштаб",
                "label_speed_unit": "Единицы скорости",
                "unit_bps": "B/c",
                "unit_kbps": "KB/c",
                "unit_mbps": "MB/c",
                "unit_mbitps": "Мбит/с",
                "settings_show_admin": "Кнопка администратора",
                "lang_ru": "Русский",
                "lang_en": "Английский",
                "theme_light": "Светлая",
                "theme_dark": "Тёмная",
                "theme_system": "Системная",
                "button_admin": "Права администратора",
                "button_restart": "Перезапустить приложение",
                "msg_admin_already": "Приложение уже запущено с правами администратора.",
                "msg_admin_button_request": "Запросить права администратора для приложения?",
                "msg_admin_terminal_hint": "Откроется Terminal: введите пароль администратора для перезапуска.",
                "msg_restart_title": "Перезапуск",
                "msg_restart_request": "Перезапустить приложение сейчас?",
                "msg_restart_failed_fmt": "Не удалось перезапустить приложение: {error}",
                "notify_title": "Уведомления",
                "notify_local": "Локальные",
                "notify_telegram": "Telegram",
                "notify_token": "Bot Token",
                "notify_chat": "Chat ID",
                "notify_save": "Сохранить",
                "notify_test": "Тест",
                "notify_saved": "Сохранено",
                "notify_test_sent": "Тест отправлен",
                "notify_error_fmt": "Ошибка: {error}",
                "settings_scheduler_title": "Планировщик сканирования",
                "scheduler_enabled": "Включить автоскан",
                "scheduler_interval_min": "Интервал, мин.",
                "scheduler_apply": "Применить",
                "scheduler_run_now": "Скан сейчас",
                "scheduler_status_on_fmt": "Планировщик: включен ({interval} мин)",
                "scheduler_status_off": "Планировщик: выключен",
                "scheduler_status_wait_fmt": "Следующий скан через ~{interval} мин",
                "msg_scheduler_applied": "Настройки планировщика сохранены",
                "settings_alerts_title": "Правила алертов",
                "alerts_enabled": "Включить алерты",
                "alert_rule_new": "Новые устройства",
                "alert_rule_removed": "Пропавшие устройства",
                "alert_rule_mac": "Смена MAC",
                "alert_rule_ports": "Изменение портов",
                "alert_rule_type": "Смена типа устройства",
                "alert_rule_risk": "Рисковые порты",
                "alert_rule_unknown": "Неопределённые устройства",
                "alert_rule_blacklist": "Совпадение с blacklist",
                "settings_lists_title": "Whitelist / Blacklist",
                "label_whitelist": "Whitelist",
                "label_blacklist": "Blacklist",
                "access_lists_hint": "Формат: IP, MAC или часть имени; разделители: запятая/точка с запятой/новая строка.",
                "settings_reports_title": "Отчёты",
                "reports_auto_scan": "Авто-отчёт после сканирования",
                "reports_dir": "Папка отчётов",
                "reports_generate": "Сформировать отчёт",
                "reports_open_dir": "Открыть папку",
                "msg_search_title": "Поиск",
                "msg_search_none": "Совпадений не найдено.",
                "msg_help_title": "Справка",
                "msg_help_copied": "Текст вкладки скопирован в буфер обмена.",
                "msg_help_saved_fmt": "Сохранено: {path}",
                "msg_save_text_title": "Сохранить текст",
                "filetype_text": "Текст",
                "filetype_markdown": "Markdown",
                "msg_error_title": "Ошибка",
                "msg_warning_title": "Предупреждение",
                "msg_export_title": "Экспорт",
                "msg_no_selection_title": "Нет выбора",
                "msg_no_selection_multi": "Выберите одно или несколько устройств",
                "msg_no_selection_device": "Выберите устройство",
                "msg_no_data_title": "Нет данных",
                "msg_no_data_export": "Нет данных для экспорта",
                "msg_export_done_open": "Экспорт завершён. Открыть файл?",
                "msg_export_failed_fmt": "Экспорт не удался: {error}",
                "msg_open_failed_fmt": "Не удалось открыть файл: {error}",
                "msg_scan_failed_fmt": "Сканирование не удалось: {error}",
                "msg_health_failed_fmt": "Health-check не удался: {error}",
                "msg_ping_failed_fmt": "Ping не удался: {error}",
                "msg_monitor_failed_fmt": "Мониторинг не удался: {error}",
                "msg_slice_failed_fmt": "Срез трафика не удался: {error}",
                "msg_pcap_failed_fmt": "PCAP не удался: {error}",
                "msg_no_interface_title": "Нет интерфейса",
                "msg_no_interface": "Выберите интерфейс",
                "msg_no_tool_title": "Нет инструмента",
                "msg_no_tool_slice": "Для среза трафика нужен tcpdump или tshark.",
                "msg_no_tool_pcap": "Для PCAP нужен tcpdump или tshark.",
                "msg_admin_title": "Права администратора",
                "msg_admin_request": "Для захвата трафика (PCAP) нужны права администратора.\nПерезапустить приложение с правами администратора?",
                "msg_admin_fail": "Не удалось запросить права администратора.\nЗапустите приложение с правами вручную.",
                "msg_no_opener": "Не найдено приложение для открытия файла",
                "msg_pcap_no_data": "PCAP: нет данных. Проверьте права и наличие tcpdump/tshark. В коммутируемой сети трафик может быть невиден без SPAN.",
                "msg_pcap_diag_no_rights": "PCAP: нет прав администратора для захвата.",
                "msg_pcap_diag_iface_down_fmt": "PCAP: интерфейс {iface} неактивен (DOWN).",
                "msg_pcap_diag_switched_iface_fmt": "PCAP: на {selected} пакетов не было, захват выполнен на {captured}.",
                "msg_pcap_diag_auto_iface_fmt": "PCAP: авто-режим выбрал интерфейс {captured}.",
                "msg_pcap_diag_all_ifaces_zero": "PCAP: на всех активных интерфейсах 0 пакетов. Проверьте реальный трафик и SPAN/зеркалирование в коммутируемой сети.",
                "msg_report_done_fmt": "Отчёт сохранён: {path}",
                "msg_report_failed_fmt": "Не удалось сформировать отчёт: {error}",
                "msg_report_no_devices": "Нет данных для отчёта",
                "live_window_title_fmt": "Свойства устройства: {name}",
                "live_start": "Старт",
                "live_stop": "Стоп",
                "live_close": "Закрыть",
                "live_status_idle": "Остановлено",
                "live_status_running": "Идёт мониторинг...",
                "live_ping": "Ping",
                "live_loss": "Потери",
                "live_traffic": "Трафик",
                "live_packets": "Пакеты",
                "live_updated": "Обновлено",
                "live_iface": "Интерфейс",
                "live_need_admin": "Нужны права администратора и tcpdump/tshark",
                "live_need_tool": "Не найден tcpdump/tshark",
                "live_no_data": "нет данных",
                "live_graph_ping": "График Ping (мс)",
                "live_graph_traffic": "График трафика (B/c)",
                "log_history_none": "Изменений не обнаружено.",
                "log_history_header": "Изменения в сети:",
                "log_history_new_fmt": "+ Новое устройство: {ip}",
                "log_history_removed_fmt": "- Устройство пропало: {ip}",
                "log_history_mac_fmt": "~ MAC изменился: {ip} {old} -> {new}",
                "log_history_ports_added_fmt": "+ Порты {ip}: добавлены {ports}",
                "log_history_ports_removed_fmt": "- Порты {ip}: удалены {ports}",
                "log_history_type_fmt": "~ Тип изменился: {ip} {old} -> {new}",
                "log_notify_error_fmt": "Уведомления: ошибка {error}",
                "log_notify_fmt": "Уведомления: {details}",
                "log_alerts_none": "Алертов нет.",
                "log_alerts_header": "Сработали алерты:",
                "log_alerts_sent_fmt": "Алерты отправлены: {count}",
                "log_alerts_send_error_fmt": "Алерты: ошибка отправки {error}",
                "log_scheduler_run": "Планировщик: запуск сканирования",
                "log_scheduler_skip_busy": "Планировщик: пропуск (сканирование или действие уже выполняется)",
                "log_pcap_tool_missing": "PCAP: не найден tcpdump/tshark. Установите для анализа трафика.",
                "log_search_start": "Запуск поиска устройств...",
                "log_auto_start": "Автоанализ устройств...",
                "log_auto_failed_fmt": "Автоанализ не удался: {error}",
                "log_auto_item_failed_fmt": "Ошибка анализа {ip}: {error}",
                "log_auto_done_fmt": "Автоанализ завершён. Обновлено: {count}",
                "log_exported_fmt": "Экспортировано: {path}",
                "log_chart_fmt": "График: {chart}",
                "help_title": "Справка NetScope",
                "help_search": "Поиск:",
                "help_find": "Найти",
                "help_next": "Далее",
                "help_reset": "Сброс",
                "help_copy_tab": "Копировать вкладку",
                "help_save_tab": "Сохранить вкладку",
                "help_tab_overview": "Обзор",
                "help_tab_scan": "Поиск",
                "help_tab_analysis": "Анализ",
                "help_tab_list": "Список",
                "help_tab_actions": "Действия",
                "help_tab_traffic": "Трафик",
                "help_tab_settings": "Настройки",
                "help_tab_notify": "Уведомления",
                "help_tab_export": "Экспорт",
                "help_tab_faq": "FAQ",
                "help_tab_cheat": "Шпаргалка",
                "profile_fast": "быстрый",
                "profile_extended": "расширенный",
                "profile_quiet": "тихий",
            },
            "en": {
                "app_title": "NetScope — network analysis",
                "tab_search": "Scan & Devices",
                "tab_actions": "Actions",
                "tab_settings": "Settings",
                "tab_help": "Help",
                "tab_logs": "Logs",
                "label_cidr": "Subnet (CIDR):",
                "label_profile": "Profile:",
                "button_scan": "Scan",
                "button_refresh_ifaces": "Refresh interfaces",
                "status_ready": "Ready",
                "status_scanning": "Scanning...",
                "status_error": "Error",
                "status_auto": "Auto analysis...",
                "status_auto_progress_fmt": "Auto analysis: {done}/{total}",
                "status_auto_done": "Auto analysis complete",
                "status_found_fmt": "Devices found: {count}",
                "status_action_health": "Running: Health-check",
                "status_action_ping": "Running: Ping",
                "status_action_iface": "Running: Interface speed",
                "status_action_slice": "Running: Traffic slice",
                "status_action_pcap": "Running: PCAP analysis",
                "info_profile": "Fast: ARP + ping. Extended: TCP probe + nmap/arp-scan. Quiet: lower concurrency, no active probes.",
                "devices_title": "Devices",
                "devices_toggle_collapse": "Collapse list",
                "devices_toggle_expand": "Expand list",
                "devices_hidden": "Device list is hidden",
                "button_export_selected": "Export selected",
                "button_export_all": "Export all",
                "label_selected_count_fmt": "Selected: {count}",
                "col_idx": "#",
                "col_ip": "IP",
                "col_name": "Name",
                "col_type": "Type",
                "col_vendor": "Vendor",
                "col_local": "Local",
                "label_device": "Device:",
                "label_select_device": "Select a device",
                "label_multiple_suffix": " (multiple)",
                "label_local_suffix": " (local)",
                "label_local_yes": "yes",
                "health_title": "Network health-check",
                "ping_title": "Connectivity (Ping)",
                "iface_title": "Local traffic (interface)",
                "pcap_title": "PCAP traffic by IP",
                "results_title": "Results",
                "label_dns": "DNS",
                "label_internet_ip": "Internet IP",
                "label_interface": "Interface",
                "iface_universal": "Auto",
                "label_interval_sec": "Interval, sec.",
                "label_packets": "Packets",
                "label_duration_sec": "Duration, sec.",
                "button_check": "Check",
                "button_speed": "Speed",
                "button_slice": "Slice",
                "button_pcap": "PCAP",
                "button_device_live": "Device Live",
                "pcap_note": "Requires tcpdump/tshark and admin privileges",
                "pcap_status_fmt": "Privileges: {rights} | Interface: {iface}",
                "pcap_status_rights_yes": "yes",
                "pcap_status_rights_no": "no",
                "pcap_status_iface_up": "UP",
                "pcap_status_iface_down": "DOWN",
                "pcap_status_iface_unknown": "?",
                "pcap_status_iface_auto": "auto (all active)",
                "pcap_status_iface_none": "not selected",
                "settings_file_fmt": "Settings file: {path}",
                "settings_ui_title": "Interface",
                "label_language": "Language",
                "label_theme": "Theme",
                "label_scale": "Scale",
                "label_speed_unit": "Speed units",
                "unit_bps": "B/s",
                "unit_kbps": "KB/s",
                "unit_mbps": "MB/s",
                "unit_mbitps": "Mbit/s",
                "settings_show_admin": "Administrator button",
                "lang_ru": "Russian",
                "lang_en": "English",
                "theme_light": "Light",
                "theme_dark": "Dark",
                "theme_system": "System",
                "button_admin": "Administrator rights",
                "button_restart": "Restart app",
                "msg_admin_already": "The app is already running with administrator privileges.",
                "msg_admin_button_request": "Request administrator privileges for the app?",
                "msg_admin_terminal_hint": "Terminal will open: enter admin password to relaunch.",
                "msg_restart_title": "Restart",
                "msg_restart_request": "Restart the app now?",
                "msg_restart_failed_fmt": "Failed to restart the app: {error}",
                "notify_title": "Notifications",
                "notify_local": "Local",
                "notify_telegram": "Telegram",
                "notify_token": "Bot Token",
                "notify_chat": "Chat ID",
                "notify_save": "Save",
                "notify_test": "Test",
                "notify_saved": "Saved",
                "notify_test_sent": "Test sent",
                "notify_error_fmt": "Error: {error}",
                "settings_scheduler_title": "Scan scheduler",
                "scheduler_enabled": "Enable auto scan",
                "scheduler_interval_min": "Interval, min",
                "scheduler_apply": "Apply",
                "scheduler_run_now": "Scan now",
                "scheduler_status_on_fmt": "Scheduler: enabled ({interval} min)",
                "scheduler_status_off": "Scheduler: disabled",
                "scheduler_status_wait_fmt": "Next scan in ~{interval} min",
                "msg_scheduler_applied": "Scheduler settings saved",
                "settings_alerts_title": "Alert rules",
                "alerts_enabled": "Enable alerts",
                "alert_rule_new": "New devices",
                "alert_rule_removed": "Removed devices",
                "alert_rule_mac": "MAC changed",
                "alert_rule_ports": "Port changes",
                "alert_rule_type": "Device type changed",
                "alert_rule_risk": "Risk ports",
                "alert_rule_unknown": "Unidentified devices",
                "alert_rule_blacklist": "Blacklist match",
                "settings_lists_title": "Whitelist / Blacklist",
                "label_whitelist": "Whitelist",
                "label_blacklist": "Blacklist",
                "access_lists_hint": "Format: IP, MAC, or name fragment; separators: comma/semicolon/new line.",
                "settings_reports_title": "Reports",
                "reports_auto_scan": "Auto report after scan",
                "reports_dir": "Reports folder",
                "reports_generate": "Generate report",
                "reports_open_dir": "Open folder",
                "msg_search_title": "Search",
                "msg_search_none": "No matches found.",
                "msg_help_title": "Help",
                "msg_help_copied": "Tab text copied to clipboard.",
                "msg_help_saved_fmt": "Saved: {path}",
                "msg_save_text_title": "Save text",
                "filetype_text": "Text",
                "filetype_markdown": "Markdown",
                "msg_error_title": "Error",
                "msg_warning_title": "Warning",
                "msg_export_title": "Export",
                "msg_no_selection_title": "No selection",
                "msg_no_selection_multi": "Select one or more devices",
                "msg_no_selection_device": "Select a device",
                "msg_no_data_title": "No data",
                "msg_no_data_export": "No data to export",
                "msg_export_done_open": "Export complete. Open the file?",
                "msg_export_failed_fmt": "Export failed: {error}",
                "msg_open_failed_fmt": "Failed to open file: {error}",
                "msg_scan_failed_fmt": "Scan failed: {error}",
                "msg_health_failed_fmt": "Health-check failed: {error}",
                "msg_ping_failed_fmt": "Ping failed: {error}",
                "msg_monitor_failed_fmt": "Monitoring failed: {error}",
                "msg_slice_failed_fmt": "Traffic slice failed: {error}",
                "msg_pcap_failed_fmt": "PCAP failed: {error}",
                "msg_no_interface_title": "No interface",
                "msg_no_interface": "Select an interface",
                "msg_no_tool_title": "Tool missing",
                "msg_no_tool_slice": "Traffic slice requires tcpdump or tshark.",
                "msg_no_tool_pcap": "PCAP requires tcpdump or tshark.",
                "msg_admin_title": "Administrator privileges",
                "msg_admin_request": "PCAP capture requires admin privileges.\nRelaunch the app with administrator rights?",
                "msg_admin_fail": "Failed to request admin privileges.\nPlease run the app as administrator.",
                "msg_no_opener": "No application found to open the file",
                "msg_pcap_no_data": "PCAP: no data. Check permissions and tcpdump/tshark. In switched networks traffic may be invisible without SPAN.",
                "msg_pcap_diag_no_rights": "PCAP: administrator privileges are not available for capture.",
                "msg_pcap_diag_iface_down_fmt": "PCAP: interface {iface} is DOWN.",
                "msg_pcap_diag_switched_iface_fmt": "PCAP: no packets on {selected}; capture switched to {captured}.",
                "msg_pcap_diag_auto_iface_fmt": "PCAP: auto mode selected interface {captured}.",
                "msg_pcap_diag_all_ifaces_zero": "PCAP: 0 packets on all active interfaces. Check real traffic and SPAN/mirroring on switched networks.",
                "msg_report_done_fmt": "Report saved: {path}",
                "msg_report_failed_fmt": "Failed to generate report: {error}",
                "msg_report_no_devices": "No data for report",
                "live_window_title_fmt": "Device properties: {name}",
                "live_start": "Start",
                "live_stop": "Stop",
                "live_close": "Close",
                "live_status_idle": "Stopped",
                "live_status_running": "Monitoring...",
                "live_ping": "Ping",
                "live_loss": "Loss",
                "live_traffic": "Traffic",
                "live_packets": "Packets",
                "live_updated": "Updated",
                "live_iface": "Interface",
                "live_need_admin": "Requires admin privileges and tcpdump/tshark",
                "live_need_tool": "tcpdump/tshark not found",
                "live_no_data": "no data",
                "live_graph_ping": "Ping chart (ms)",
                "live_graph_traffic": "Traffic chart (B/s)",
                "log_history_none": "No changes detected.",
                "log_history_header": "Network changes:",
                "log_history_new_fmt": "+ New device: {ip}",
                "log_history_removed_fmt": "- Device removed: {ip}",
                "log_history_mac_fmt": "~ MAC changed: {ip} {old} -> {new}",
                "log_history_ports_added_fmt": "+ Ports {ip}: added {ports}",
                "log_history_ports_removed_fmt": "- Ports {ip}: removed {ports}",
                "log_history_type_fmt": "~ Type changed: {ip} {old} -> {new}",
                "log_notify_error_fmt": "Notifications: error {error}",
                "log_notify_fmt": "Notifications: {details}",
                "log_alerts_none": "No alerts fired.",
                "log_alerts_header": "Alerts fired:",
                "log_alerts_sent_fmt": "Alerts sent: {count}",
                "log_alerts_send_error_fmt": "Alerts: send error {error}",
                "log_scheduler_run": "Scheduler: starting scan",
                "log_scheduler_skip_busy": "Scheduler: skipped (scan/action already in progress)",
                "log_pcap_tool_missing": "PCAP: tcpdump/tshark not found. Install for traffic analysis.",
                "log_search_start": "Starting device scan...",
                "log_auto_start": "Auto analysis of devices...",
                "log_auto_failed_fmt": "Auto analysis failed: {error}",
                "log_auto_item_failed_fmt": "Failed to identify {ip}: {error}",
                "log_auto_done_fmt": "Auto analysis complete. Updated: {count}",
                "log_exported_fmt": "Exported: {path}",
                "log_chart_fmt": "Chart: {chart}",
                "help_title": "NetScope Help",
                "help_search": "Search:",
                "help_find": "Find",
                "help_next": "Next",
                "help_reset": "Reset",
                "help_copy_tab": "Copy tab",
                "help_save_tab": "Save tab",
                "help_tab_overview": "Overview",
                "help_tab_scan": "Scan",
                "help_tab_analysis": "Analysis",
                "help_tab_list": "List",
                "help_tab_actions": "Actions",
                "help_tab_traffic": "Traffic",
                "help_tab_settings": "Settings",
                "help_tab_notify": "Notifications",
                "help_tab_export": "Export",
                "help_tab_faq": "FAQ",
                "help_tab_cheat": "Cheat sheet",
                "profile_fast": "fast",
                "profile_extended": "extended",
                "profile_quiet": "quiet",
            },
        }

    def _t(self, key: str, **kwargs) -> str:
        data = self.i18n.get(self.lang, {})
        base = self.i18n.get("ru", {})
        text = data.get(key, base.get(key, key))
        if kwargs:
            try:
                return text.format(**kwargs)
            except Exception:
                return text
        return text

    def _l(self, ru: str, en: str) -> str:
        return en if self.lang == "en" else ru

    def _normalize_lang(self, value: object) -> str:
        val = str(value or "").lower()
        return "en" if val.startswith("en") else "ru"

    def _normalize_theme(self, value: object) -> str:
        val = str(value or "").lower()
        if val in ("system", "sys", "auto"):
            return "system"
        return "dark" if val == "dark" else "light"

    def _effective_theme(self) -> str:
        if self.theme_name != "system":
            return self.theme_name
        try:
            mode = ctk.get_appearance_mode()
            if str(mode).lower().startswith("dark"):
                return "dark"
            if str(mode).lower().startswith("light"):
                return "light"
        except Exception:
            pass
        return "dark"

    def _normalize_scale(self, value: object) -> int:
        try:
            scale = int(value)
        except Exception:
            scale = 100
        return min(200, max(50, scale))

    def _normalize_speed_unit(self, value: object) -> str:
        unit = str(value or "").strip().upper()
        allowed = {"B/S", "KB/S", "MB/S", "MBIT/S"}
        return unit if unit in allowed else "B/S"

    def _normalize_profile(self, value: object) -> str:
        val = str(value or "").lower()
        mapping = {
            "fast": "fast",
            "extended": "extended",
            "quiet": "quiet",
            "быстрый": "fast",
            "расширенный": "extended",
            "тихий": "quiet",
        }
        return mapping.get(val, "fast")

    def _profile_labels(self) -> dict:
        return {
            "fast": self._t("profile_fast"),
            "extended": self._t("profile_extended"),
            "quiet": self._t("profile_quiet"),
        }

    def _profile_label(self, code: str) -> str:
        return self._profile_labels().get(code, self._t("profile_fast"))

    def _profile_code_from_label(self, label: str) -> str:
        labels = self._profile_labels()
        for code, text in labels.items():
            if text.lower() == label.strip().lower():
                return code
        return "fast"

    def _lang_labels(self) -> dict:
        return {
            "ru": self._t("lang_ru"),
            "en": self._t("lang_en"),
        }

    def _lang_code_from_label(self, label: str) -> str:
        for code, text in self._lang_labels().items():
            if text.lower() == label.strip().lower():
                return code
        return "ru"

    def _theme_labels(self) -> dict:
        return {
            "light": self._t("theme_light"),
            "dark": self._t("theme_dark"),
            "system": self._t("theme_system"),
        }

    def _theme_code_from_label(self, label: str) -> str:
        for code, text in self._theme_labels().items():
            if text.lower() == label.strip().lower():
                return code
        return "system"

    def _scale_label(self, value: int) -> str:
        return f"{value}%"

    def _speed_unit_labels(self) -> dict:
        return {
            "B/S": self._t("unit_bps"),
            "KB/S": self._t("unit_kbps"),
            "MB/S": self._t("unit_mbps"),
            "MBIT/S": self._t("unit_mbitps"),
        }

    def _speed_unit_label(self, code: str) -> str:
        return self._speed_unit_labels().get(
            self._normalize_speed_unit(code), self._t("unit_bps")
        )

    def _speed_unit_code_from_label(self, label: str) -> str:
        target = str(label or "").strip().lower()
        for code, text in self._speed_unit_labels().items():
            if text.strip().lower() == target:
                return code
        return "B/S"

    def _bind_text(self, widget: tk.Widget, key: str, prop: str = "text") -> tk.Widget:
        self._tr_widgets.append((widget, key, prop))
        try:
            widget.configure(**{prop: self._t(key)})
        except Exception:
            pass
        return widget

    def _register_tab(self, tab: tk.Widget, key: str) -> None:
        self._tr_tabs.append((tab, key))
        self.notebook.tab(tab, text=self._t(key))

    def _apply_language(self) -> None:
        self.root.title(self._t("app_title"))
        for widget, key, prop in self._tr_widgets:
            try:
                widget.configure(**{prop: self._t(key)})
            except Exception:
                pass
        for tab, key in self._tr_tabs:
            self.notebook.tab(tab, text=self._t(key))
        self._refresh_header_labels()
        self._update_sort_headers()
        if hasattr(self, "tab_buttons"):
            self._update_tab_buttons(update_text=True)
        self._refresh_auto_button_widths()
        if hasattr(self, "mode_var"):
            self._sync_profile_label()
        if hasattr(self, "lang_var"):
            self.lang_var.set(self._lang_labels().get(self.lang, self._t("lang_ru")))
            if hasattr(self, "lang_combo"):
                self.lang_combo.configure(values=list(self._lang_labels().values()))
                try:
                    self.lang_combo.set(self.lang_var.get())
                except Exception:
                    pass
        if hasattr(self, "theme_var"):
            self.theme_var.set(self._theme_labels().get(self.theme_name, self._t("theme_light")))
            if hasattr(self, "theme_combo"):
                self.theme_combo.configure(values=list(self._theme_labels().values()))
                try:
                    self.theme_combo.set(self.theme_var.get())
                except Exception:
                    pass
        if hasattr(self, "scale_var"):
            self.scale_var.set(self._scale_label(self.scale_percent))
            if hasattr(self, "scale_combo"):
                try:
                    self.scale_combo.set(self.scale_var.get())
                except Exception:
                    pass
        if hasattr(self, "speed_unit_var"):
            self.speed_unit_var.set(self._speed_unit_label(self.traffic_speed_unit))
            if hasattr(self, "speed_unit_combo"):
                self.speed_unit_combo.configure(values=list(self._speed_unit_labels().values()))
                try:
                    self.speed_unit_combo.set(self.speed_unit_var.get())
                except Exception:
                    pass
        if hasattr(self, "info_label"):
            self.info_label.configure(text=self._t("info_profile"))
        if hasattr(self, "search_status_key"):
            self._set_search_status(self.search_status_key, **getattr(self, "search_status_kwargs", {}))
        if hasattr(self, "devices_collapsed_label"):
            self.devices_collapsed_label.configure(text=self._t("devices_hidden"))
        if hasattr(self, "settings_info_label"):
            self.settings_info_label.configure(
                text=self._t("settings_file_fmt", path=self.settings_path)
            )
        if hasattr(self, "scheduler_status_label"):
            self._update_scheduler_status_label()
        self._update_toggle_devices_text()
        if hasattr(self, "tree"):
            self.on_select_device()
        if hasattr(self, "pcap_iface_combo"):
            self._refresh_interfaces()
        if hasattr(self, "help_toolbar"):
            self._layout_help_toolbar()
        self._update_pcap_status_line()

    def _sync_profile_label(self) -> None:
        labels = self._profile_labels()
        if hasattr(self, "mode_combo"):
            self.mode_combo.configure(values=list(labels.values()))
        if hasattr(self, "mode_var"):
            self.mode_var.set(labels.get(self.profile_code, self._t("profile_fast")))
            if hasattr(self, "mode_combo"):
                try:
                    self.mode_combo.set(self.mode_var.get())
                except Exception:
                    pass

    def _refresh_header_labels(self) -> None:
        self.header_labels = {
            "idx": self._t("col_idx"),
            "ip": self._t("col_ip"),
            "name": self._t("col_name"),
            "type": self._t("col_type"),
            "vendor": self._t("col_vendor"),
            "local": self._t("col_local"),
        }

    def _update_toggle_devices_text(self) -> None:
        if not hasattr(self, "toggle_devices_button"):
            return
        key = "devices_toggle_collapse" if self.devices_visible else "devices_toggle_expand"
        self.toggle_devices_button.configure(text=self._t(key))

    def _set_search_status(self, key: str, **kwargs) -> None:
        self.search_status_key = key
        self.search_status_kwargs = kwargs
        if hasattr(self, "search_status"):
            self.search_status.configure(text=self._t(key, **kwargs))

    def _admin_button_enabled(self) -> bool:
        return True

    def _update_admin_button_state(self) -> None:
        button = getattr(self, "admin_action_button", None)
        if button is None:
            self._update_pcap_status_line()
            return
        colors = self._theme_palette()
        if self._is_admin():
            button.configure(
                state="disabled",
                fg_color=colors["accent"],
                hover_color=colors["accent"],
                text_color="#ffffff",
                bg_color=colors["bg"],
            )
        else:
            button.configure(
                state="normal",
                fg_color=colors["tab_pill_bg"],
                hover_color=colors["tab_pill_hover"],
                text_color=colors["tab_pill_text"],
                bg_color=colors["bg"],
            )
        self._update_pcap_status_line()

    def _request_admin_rights(self) -> None:
        if self._is_admin():
            self._update_admin_button_state()
            return
        if platform.system().lower() == "darwin":
            messagebox.showinfo(
                self._t("msg_admin_title"),
                self._t("msg_admin_terminal_hint"),
            )
        if self._relaunch_as_admin():
            self.root.destroy()
            return
        messagebox.showerror(
            self._t("msg_error_title"),
            self._t("msg_admin_fail"),
        )

    def _restart_application(self) -> None:
        if not messagebox.askyesno(
            self._t("msg_restart_title"),
            self._t("msg_restart_request"),
        ):
            return
        self._save_app_settings(show_status=False)
        exe, args, cwd = self._build_relaunch_command()
        try:
            subprocess.Popen([exe, *args], cwd=cwd)
        except Exception as exc:
            messagebox.showerror(
                self._t("msg_error_title"),
                self._t("msg_restart_failed_fmt", error=exc),
            )
            return
        self._on_app_close()

    def _init_tab_bar(self) -> None:
        for child in self.tab_bar.winfo_children():
            child.destroy()
        colors = self._theme_palette()
        self.tab_buttons: dict[str, ctk.CTkButton] = {}
        self._tab_by_key = {
            "tab_search": self.tab_search,
            "tab_actions": self.tab_actions,
            "tab_settings": self.tab_settings,
            "tab_help": self.tab_help,
            "tab_logs": self.tab_logs,
        }
        for key, tab in self._tab_by_key.items():
            btn = ctk.CTkButton(
                self.tab_bar,
                text=self._t(key),
                command=lambda t=tab: self._select_tab(t),
                fg_color=colors["tab_pill_bg"],
                hover_color=colors["tab_pill_hover"],
                text_color=colors["tab_pill_text"],
                corner_radius=18,
                height=36,
                width=170,
                border_width=0,
                bg_color=colors["bg"],
            )
            self.tab_buttons[key] = btn
        self.tab_bar.bind("<Configure>", self._layout_main_tab_buttons)
        self._layout_main_tab_buttons()
        self._update_tab_buttons()

    def _layout_main_tab_buttons(self, _event=None) -> None:
        if not hasattr(self, "tab_bar") or not hasattr(self, "tab_buttons"):
            return
        keys = [key for key in self._tab_by_key if key in self.tab_buttons]
        if not keys:
            return
        width = self.tab_bar.winfo_width()
        if width <= 1:
            self.root.after(30, self._layout_main_tab_buttons)
            return

        pad_x = 6
        min_button_w = 150
        max_button_w = 210
        max_cols = max(1, width // (min_button_w + pad_x * 2))
        cols = min(len(keys), max_cols)
        avail_per_col = max(1, (width - cols * pad_x * 2) // cols)
        button_w = max(min_button_w, min(max_button_w, avail_per_col))

        prev_cols = int(getattr(self, "_main_tab_cols", 0))
        for col in range(max(prev_cols, cols)):
            self.tab_bar.grid_columnconfigure(col, weight=0, uniform="")
        for col in range(cols):
            self.tab_bar.grid_columnconfigure(col, weight=1, uniform="main_tabs")
        self._main_tab_cols = cols

        for idx, key in enumerate(keys):
            row = idx // cols
            col = idx % cols
            btn = self.tab_buttons[key]
            btn.grid(row=row, column=col, sticky="ew", padx=pad_x, pady=4)
            btn.configure(width=button_w)

    def _init_help_tab_bar(self) -> None:
        if not hasattr(self, "help_tab_bar"):
            return
        for child in self.help_tab_bar.winfo_children():
            child.destroy()
        colors = self._theme_palette()
        self.help_tab_buttons: dict[str, ctk.CTkButton] = {}
        for key in self.help_tab_order:
            label = self.help_tab_labels.get(key, key)
            btn = ctk.CTkButton(
                self.help_tab_bar,
                text=label,
                command=lambda k=key: self._select_help_tab(k),
                fg_color=colors["tab_pill_bg"],
                hover_color=colors["tab_pill_hover"],
                text_color=colors["tab_pill_text"],
                corner_radius=16,
                height=32,
                width=140,
                border_width=0,
                bg_color=colors["bg"],
            )
            self.help_tab_buttons[key] = btn
        self.help_tab_bar.bind("<Configure>", self._layout_help_tab_buttons)
        self._layout_help_tab_buttons()
        self._update_help_tab_buttons()

    def _layout_help_tab_buttons(self, _event=None) -> None:
        if not hasattr(self, "help_tab_bar") or not hasattr(self, "help_tab_buttons"):
            return
        ordered_keys = [key for key in self.help_tab_order if key in self.help_tab_buttons]
        if not ordered_keys:
            return
        width = self.help_tab_bar.winfo_width()
        if width <= 1:
            self.root.after(30, self._layout_help_tab_buttons)
            return

        pad_x = 4
        min_button_w = 120
        max_button_w = 170
        max_cols = max(1, width // (min_button_w + pad_x * 2))
        cols = min(len(ordered_keys), max_cols)
        avail_per_col = max(1, (width - cols * pad_x * 2) // cols)
        button_w = max(min_button_w, min(max_button_w, avail_per_col))

        prev_cols = int(getattr(self, "_help_tab_cols", 0))
        for col in range(max(prev_cols, cols)):
            self.help_tab_bar.grid_columnconfigure(col, weight=0, uniform="")
        for col in range(cols):
            self.help_tab_bar.grid_columnconfigure(col, weight=1, uniform="help_tabs")
        self._help_tab_cols = cols

        for idx, key in enumerate(ordered_keys):
            row = idx // cols
            col = idx % cols
            btn = self.help_tab_buttons[key]
            btn.grid(row=row, column=col, sticky="ew", padx=pad_x, pady=4)
            btn.configure(width=button_w)

    def _layout_help_toolbar(self, _event=None) -> None:
        if not hasattr(self, "help_toolbar"):
            return
        width = self.help_toolbar.winfo_width()
        if width <= 1:
            self.root.after(30, self._layout_help_toolbar)
            return

        # Row layout shifts as the window gets narrower.
        if width >= 1060:
            save_row, copy_row = 0, 0
            find_row, next_row, reset_row = 0, 0, 0
            self.help_search_entry.configure(width=240)
        elif width >= 820:
            save_row, copy_row = 1, 1
            find_row, next_row, reset_row = 0, 0, 0
            self.help_search_entry.configure(width=220)
        else:
            save_row, copy_row = 2, 2
            find_row, next_row, reset_row = 1, 1, 1
            self.help_search_entry.configure(width=180)

        self.help_find_button.grid_configure(row=find_row, column=2, sticky="w", padx=4, pady=2)
        self.help_next_button.grid_configure(row=next_row, column=3, sticky="w", padx=4, pady=2)
        self.help_reset_button.grid_configure(row=reset_row, column=4, sticky="w", padx=4, pady=2)
        self.help_save_button.grid_configure(row=save_row, column=6, sticky="e", padx=4, pady=2)
        self.help_copy_button.grid_configure(row=copy_row, column=7, sticky="e", padx=4, pady=2)

    def _select_help_tab(self, key: str) -> None:
        if not hasattr(self, "help_notebook"):
            return
        frame = self.help_key_to_tab.get(key)
        if frame:
            self.help_notebook.select(frame)
        self._update_help_tab_buttons()

    def _on_help_tab_changed(self, _event=None) -> None:
        self._update_help_tab_buttons()

    def _update_help_tab_buttons(self) -> None:
        if not hasattr(self, "help_tab_buttons"):
            return
        self._layout_help_tab_buttons()
        colors = self._theme_palette()
        selected = self.help_notebook.select() if hasattr(self, "help_notebook") else ""
        for key, btn in self.help_tab_buttons.items():
            frame = self.help_key_to_tab.get(key)
            is_active = str(frame) == selected if frame else False
            btn.configure(
                fg_color=colors["tab_pill_active"] if is_active else colors["tab_pill_bg"],
                hover_color=colors["tab_pill_hover"],
                text_color=colors["tab_pill_text_active"]
                if is_active
                else colors["tab_pill_text"],
                bg_color=colors["bg"],
            )

    def _select_tab(self, tab: tk.Widget) -> None:
        self.notebook.select(tab)
        self._update_tab_buttons()

    def _on_tab_changed(self, _event=None) -> None:
        self._update_tab_buttons()

    def _update_tab_buttons(self, update_text: bool = False) -> None:
        if not hasattr(self, "tab_buttons"):
            return
        self._layout_main_tab_buttons()
        colors = self._theme_palette()
        selected = self.notebook.select()
        for key, btn in self.tab_buttons.items():
            tab = self._tab_by_key.get(key)
            is_active = str(tab) == selected if tab else False
            btn.configure(
                fg_color=colors["tab_pill_active"] if is_active else colors["tab_pill_bg"],
                hover_color=colors["tab_pill_hover"],
                text_color=colors["tab_pill_text_active"]
                if is_active
                else colors["tab_pill_text"],
                bg_color=colors["bg"],
            )
            if update_text:
                btn.configure(text=self._t(key))
    def _apply_scale(self) -> None:
        scale = self.scale_percent / 100.0
        self.root.tk.call("tk", "scaling", scale)
        try:
            ctk.set_widget_scaling(scale)
        except Exception:
            pass

    def _ctk_parent_bg(self, parent: tk.Widget) -> str:
        try:
            bg = parent.cget("bg")
            if bg:
                return bg
        except Exception:
            pass
        colors = self._theme_palette()
        return colors["bg"]

    def _draw_card(self, info: dict) -> None:
        canvas: tk.Canvas = info["canvas"]
        width = canvas.winfo_width()
        height = canvas.winfo_height()
        if width <= 2 or height <= 2:
            return
        r = min(int(info.get("radius", 12)), width // 2, height // 2)
        fill = info.get("fill", "#ffffff")
        outline = info.get("outline", "#e6e8ec")
        shadow = info.get("shadow")
        canvas.delete("card")
        x1, y1, x2, y2 = 1, 1, width - 1, height - 1

        def _draw_round_box(
            left: int,
            top: int,
            right: int,
            bottom: int,
            radius: int,
            box_fill: str,
            box_outline: str = "",
            box_width: int = 0,
        ) -> None:
            if right <= left or bottom <= top:
                return
            radius = max(0, min(radius, (right - left) // 2, (bottom - top) // 2))
            if radius <= 0:
                canvas.create_rectangle(
                    left,
                    top,
                    right,
                    bottom,
                    fill=box_fill,
                    outline=box_outline,
                    width=box_width,
                    tags="card",
                )
                return

            # Fill.
            canvas.create_rectangle(
                left + radius,
                top,
                right - radius,
                bottom,
                fill=box_fill,
                outline="",
                width=0,
                tags="card",
            )
            canvas.create_rectangle(
                left,
                top + radius,
                right,
                bottom - radius,
                fill=box_fill,
                outline="",
                width=0,
                tags="card",
            )
            canvas.create_oval(
                left,
                top,
                left + radius * 2,
                top + radius * 2,
                fill=box_fill,
                outline="",
                width=0,
                tags="card",
            )
            canvas.create_oval(
                right - radius * 2,
                top,
                right,
                top + radius * 2,
                fill=box_fill,
                outline="",
                width=0,
                tags="card",
            )
            canvas.create_oval(
                left,
                bottom - radius * 2,
                left + radius * 2,
                bottom,
                fill=box_fill,
                outline="",
                width=0,
                tags="card",
            )
            canvas.create_oval(
                right - radius * 2,
                bottom - radius * 2,
                right,
                bottom,
                fill=box_fill,
                outline="",
                width=0,
                tags="card",
            )

            # Outline.
            if box_outline and box_width > 0:
                canvas.create_line(
                    left + radius,
                    top,
                    right - radius,
                    top,
                    fill=box_outline,
                    width=box_width,
                    tags="card",
                )
                canvas.create_line(
                    left + radius,
                    bottom,
                    right - radius,
                    bottom,
                    fill=box_outline,
                    width=box_width,
                    tags="card",
                )
                canvas.create_line(
                    left,
                    top + radius,
                    left,
                    bottom - radius,
                    fill=box_outline,
                    width=box_width,
                    tags="card",
                )
                canvas.create_line(
                    right,
                    top + radius,
                    right,
                    bottom - radius,
                    fill=box_outline,
                    width=box_width,
                    tags="card",
                )
                canvas.create_arc(
                    left,
                    top,
                    left + radius * 2,
                    top + radius * 2,
                    start=90,
                    extent=90,
                    style=tk.ARC,
                    outline=box_outline,
                    width=box_width,
                    tags="card",
                )
                canvas.create_arc(
                    right - radius * 2,
                    top,
                    right,
                    top + radius * 2,
                    start=0,
                    extent=90,
                    style=tk.ARC,
                    outline=box_outline,
                    width=box_width,
                    tags="card",
                )
                canvas.create_arc(
                    left,
                    bottom - radius * 2,
                    left + radius * 2,
                    bottom,
                    start=180,
                    extent=90,
                    style=tk.ARC,
                    outline=box_outline,
                    width=box_width,
                    tags="card",
                )
                canvas.create_arc(
                    right - radius * 2,
                    bottom - radius * 2,
                    right,
                    bottom,
                    start=270,
                    extent=90,
                    style=tk.ARC,
                    outline=box_outline,
                    width=box_width,
                    tags="card",
                )

        if shadow:
            _draw_round_box(x1 + 2, y1 + 2, x2 + 2, y2 + 2, r, shadow)
        _draw_round_box(x1, y1, x2, y2, r, fill, outline, 1)

    def _create_card(
        self,
        parent: tk.Widget,
        title_key: str | None = None,
        title_text: str | None = None,
        padding: int = 10,
        radius: int = 12,
        auto_height: bool = True,
    ) -> tuple[tk.Frame, tk.Canvas]:
        colors = self._theme_palette()
        canvas = tk.Canvas(parent, highlightthickness=0, bd=0, bg=colors["bg"])
        inner = tk.Frame(canvas, bg=colors["card"])
        window = canvas.create_window((padding, padding), window=inner, anchor="nw")
        content = tk.Frame(inner, bg=colors["card"])
        info = {
            "canvas": canvas,
            "inner": inner,
            "content": content,
            "window": window,
            "radius": radius,
            "pad": padding,
            "fill": colors["card"],
            "outline": colors.get("card_outline", colors["border"]),
            "shadow": colors.get("shadow"),
        }

        def _on_configure(event, info=info, auto=auto_height):
            pad = info["pad"]
            width = max(0, event.width - pad * 2)
            canvas.itemconfigure(window, width=width)
            if not auto:
                height = max(0, event.height - pad * 2)
                canvas.itemconfigure(window, height=height)
            self._draw_card(info)

        canvas.bind("<Configure>", _on_configure)
        if auto_height:
            def _on_inner_configure(_event, info=info, pad=padding):
                height = inner.winfo_reqheight() + pad * 2
                canvas.configure(height=height)
                self._draw_card(info)

            inner.bind("<Configure>", _on_inner_configure)

        if title_key or title_text:
            title = tk.Label(
                inner,
                text=title_text or self._t(title_key or ""),
                bg=colors["card"],
                fg=colors["text"],
                font=("TkDefaultFont", 10, "bold"),
            )
            if title_key:
                self._bind_text(title, title_key)
            title.pack(anchor="w", padx=8, pady=(6, 2))
            info["title"] = title
            content.pack(fill=tk.BOTH, expand=True, padx=6, pady=(0, 6))
        else:
            content.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

        self._cards.append(info)
        return content, canvas

    def _register_ctk(self, widget: object, kind: str) -> object:
        self._ctk_widgets.append((widget, kind))
        return widget

    def _ctk_safe_configure(self, widget: object, **kwargs) -> None:
        try:
            widget.configure(**kwargs)
        except Exception:
            pass

    def _bind_combobox_click_open(self, combo: object) -> None:
        def _on_click(event=None, widget=combo):
            try:
                if str(widget.cget("state")) == "disabled":
                    return "break"
            except Exception:
                pass
            clicked = getattr(widget, "_clicked", None)
            if callable(clicked):
                try:
                    clicked(event)
                except Exception:
                    clicked()
                return "break"
            opener = getattr(widget, "_open_dropdown_menu", None)
            if callable(opener):
                opener()
                return "break"
            return None

        targets = [combo]
        try:
            targets.extend(list(combo.winfo_children()))
        except Exception:
            pass
        for target in targets:
            try:
                target.bind("<Button-1>", _on_click, add="+")
            except Exception:
                pass

    def _button_auto_width(self, text: str) -> int:
        label = str(text or "").strip() or " "
        try:
            font = tkfont.nametofont("TkDefaultFont")
            measured = int(font.measure(label)) + 46
        except Exception:
            measured = len(label) * 9 + 46
        return max(88, min(250, measured))

    def _refresh_auto_button_widths(self) -> None:
        if not self._ctk_widgets:
            return
        for widget, kind in self._ctk_widgets:
            if kind != "button":
                continue
            if not bool(getattr(widget, "_netscope_auto_width", False)):
                continue
            try:
                text = widget.cget("text")
            except Exception:
                text = ""
            self._ctk_safe_configure(widget, width=self._button_auto_width(str(text)))

    def _ctk_button(
        self,
        parent: tk.Widget,
        text_key: str,
        command=None,
        width: int | None = None,
    ) -> ctk.CTkButton:
        colors = self._theme_palette()
        auto_width = width is None
        initial_width = width if width is not None else self._button_auto_width(self._t(text_key))
        btn = ctk.CTkButton(
            parent,
            text=self._t(text_key),
            command=command,
            fg_color=colors["button"],
            hover_color=colors["button_active"],
            text_color=colors["text"],
            corner_radius=10,
            border_width=0,
            bg_color=self._ctk_parent_bg(parent),
            width=initial_width,
        )
        btn._netscope_auto_width = auto_width
        self._register_ctk(btn, "button")
        self._bind_text(btn, text_key)
        return btn

    def _ctk_entry(
        self, parent: tk.Widget, textvariable: tk.StringVar, width: int | None = None
    ) -> ctk.CTkEntry:
        colors = self._theme_palette()
        entry = ctk.CTkEntry(
            parent,
            textvariable=textvariable,
            fg_color=colors["entry"],
            text_color=colors["text"],
            border_width=2,
            border_color=colors["border"],
            corner_radius=8,
            bg_color=self._ctk_parent_bg(parent),
        )
        if width is not None:
            entry.configure(width=width)
        entry._netscope_border_color = colors["border"]
        entry._netscope_focus_color = colors["accent"]

        def _focus_in(_event, widget=entry):
            widget.configure(border_color=widget._netscope_focus_color)

        def _focus_out(_event, widget=entry):
            widget.configure(border_color=widget._netscope_border_color)

        entry.bind("<FocusIn>", _focus_in)
        entry.bind("<FocusOut>", _focus_out)
        self._bind_paste_widget(entry)
        self._register_ctk(entry, "entry")
        return entry

    def _ctk_optionmenu(
        self,
        parent: tk.Widget,
        variable: tk.StringVar,
        values: list[str],
        command=None,
        width: int | None = None,
    ) -> ctk.CTkOptionMenu:
        colors = self._theme_palette()
        def _on_change(value):
            if command:
                try:
                    command()
                except TypeError:
                    command(value)
        menu = ctk.CTkOptionMenu(
            parent,
            variable=variable,
            values=values,
            command=_on_change,
            fg_color=colors["entry"],
            button_color=colors["entry"],
            button_hover_color=colors["entry_focus"],
            text_color=colors["text"],
            dropdown_fg_color=colors["card"],
            dropdown_hover_color=colors["button_active"],
            dropdown_text_color=colors["text"],
            corner_radius=8,
            bg_color=self._ctk_parent_bg(parent),
        )
        if width is not None:
            menu.configure(width=width)
        self._register_ctk(menu, "optionmenu")
        return menu

    def _ctk_optionmenu_border(
        self,
        parent: tk.Widget,
        variable: tk.StringVar,
        values: list[str],
        command=None,
        width: int | None = None,
    ) -> tuple[ctk.CTkFrame, object]:
        colors = self._theme_palette()
        bg_color = self._ctk_parent_bg(parent)
        def _on_change(value=None):
            if command:
                try:
                    command()
                except TypeError:
                    command(value)
        border = ctk.CTkFrame(
            parent,
            fg_color=colors["border"],
            corner_radius=10,
            border_width=0,
            bg_color=bg_color,
        )
        sep = ctk.CTkFrame(border, fg_color=colors["border"], width=1, height=10)
        border._netscope_sep = sep
        border._netscope_sep_color = colors["border"]
        border._netscope_sep_focus = colors["accent"]
        border._netscope_arrow_w = 30
        border._netscope_border_thickness = 2

        def _place_sep(_event=None, frame=border):
            try:
                w = frame.winfo_width()
                h = frame.winfo_height()
                if w <= 0 or h <= 0:
                    return
                t = frame._netscope_border_thickness
                x = max(2, w - frame._netscope_arrow_w)
                frame._netscope_sep.place(
                    x=x, y=t, width=t, height=max(0, h - t * 2)
                )
            except Exception:
                pass

        border.bind("<Configure>", _place_sep)
        border._netscope_bg_color = bg_color
        use_combo = False
        try:
            menu = ctk.CTkComboBox(
                border,
                variable=variable,
                values=values,
                command=_on_change,
                fg_color=colors["entry"],
                text_color=colors["text"],
                button_color=colors["entry"],
                button_hover_color=colors["entry_focus"],
                dropdown_fg_color=colors["card"],
                dropdown_hover_color=colors["button_active"],
                dropdown_text_color=colors["text"],
                corner_radius=8,
                bg_color=bg_color,
            )
            if width is not None:
                menu.configure(width=width)
            self._ctk_safe_configure(menu, border_width=0)
            # Keep dropdowns non-editable: user can only pick from the list.
            self._ctk_safe_configure(menu, state="readonly")
            menu._netscope_readonly = True
            menu._netscope_border_color = colors["border"]
            menu._netscope_focus_color = colors["accent"]

            def _focus_in(_event, widget=menu):
                self._ctk_safe_configure(widget, border_color=widget._netscope_focus_color)
                try:
                    border._netscope_sep.configure(fg_color=border._netscope_sep_focus)
                except Exception:
                    pass

            def _focus_out(_event, widget=menu):
                self._ctk_safe_configure(widget, border_color=widget._netscope_border_color)
                try:
                    border._netscope_sep.configure(fg_color=border._netscope_sep_color)
                except Exception:
                    pass

            menu.bind("<FocusIn>", _focus_in)
            menu.bind("<FocusOut>", _focus_out)
            self._bind_paste_widget(menu)
            self._bind_combobox_click_open(menu)
            self._register_ctk(menu, "combobox")
            border._netscope_use_border = True
            use_combo = True
        except Exception:
            menu = self._ctk_optionmenu(
                border, variable=variable, values=values, command=command, width=width
            )
            menu.configure(corner_radius=8)
            menu._netscope_readonly = True
            border._netscope_border_color = colors["border"]
            border._netscope_focus_color = colors["accent"]
            border._netscope_use_border = True

            def _focus_in(_event, frame=border):
                frame.configure(fg_color=frame._netscope_focus_color)
                try:
                    frame._netscope_sep.configure(fg_color=frame._netscope_sep_focus)
                except Exception:
                    pass

            def _focus_out(_event, frame=border):
                frame.configure(fg_color=frame._netscope_border_color)
                try:
                    frame._netscope_sep.configure(fg_color=frame._netscope_sep_color)
                except Exception:
                    pass

            menu.bind("<FocusIn>", _focus_in)
            menu.bind("<FocusOut>", _focus_out)

        t = border._netscope_border_thickness
        menu.pack(padx=t, pady=t)
        self._ctk_optionmenu_borders.append(border)
        self._register_ctk(border, "optionmenu_border")
        return border, menu

    def _ctk_checkbox(
        self,
        parent: tk.Widget,
        text_key: str,
        variable: tk.BooleanVar,
        command=None,
    ) -> ctk.CTkCheckBox:
        colors = self._theme_palette()
        chk = ctk.CTkCheckBox(
            parent,
            text=self._t(text_key),
            variable=variable,
            command=command,
            fg_color=colors["accent"],
            border_color=colors["border"],
            text_color=colors["text"],
            hover_color=colors["accent"],
            corner_radius=4,
            bg_color=self._ctk_parent_bg(parent),
        )
        self._register_ctk(chk, "checkbox")
        self._bind_text(chk, text_key)
        return chk

    def _ctk_scrollbar(
        self, parent: tk.Widget, command, width: int = 12, orientation: str = "vertical"
    ) -> ctk.CTkScrollbar:
        colors = self._theme_palette()
        bg = self._ctk_parent_bg(parent)
        sb = ctk.CTkScrollbar(
            parent,
            command=command,
            width=width,
            fg_color=bg,
            button_color=colors["muted"],
            button_hover_color=colors["text"],
            corner_radius=10,
            bg_color=bg,
            orientation=orientation,
        )
        self._register_ctk(sb, "scrollbar")
        return sb

    def _wheel_delta(self, event) -> int:
        if getattr(event, "num", None) in (4, 5):
            return -1 if event.num == 4 else 1
        if sys.platform == "darwin":
            return -1 if event.delta > 0 else 1
        return -int(event.delta / 120) if event.delta else 0

    def _bind_mousewheel_widget(
        self, widget: tk.Widget, scroll_target: tk.Widget | None = None
    ) -> None:
        target = scroll_target or widget

        def _on_wheel(e, w=target):
            delta = self._wheel_delta(e)
            if delta:
                try:
                    w.yview_scroll(delta, "units")
                except Exception:
                    pass
            return "break"

        widget.bind("<MouseWheel>", _on_wheel, add="+")
        widget.bind("<Button-4>", _on_wheel, add="+")
        widget.bind("<Button-5>", _on_wheel, add="+")

    def _bind_mousewheel_descendants(
        self, root_widget: tk.Widget, scroll_target: tk.Widget
    ) -> None:
        self._bind_mousewheel_widget(root_widget, scroll_target=scroll_target)
        for child in root_widget.winfo_children():
            self._bind_mousewheel_descendants(child, scroll_target)

    def _is_descendant_of(self, widget: tk.Widget | None, parent: tk.Widget) -> bool:
        current = widget
        while current is not None:
            if current == parent:
                return True
            current = getattr(current, "master", None)
        return False

    def _bind_mousewheel_area(self, area_widget: tk.Widget, scroll_target: tk.Widget) -> None:
        def _on_wheel(event):
            try:
                x, y = self.root.winfo_pointerxy()
                under_pointer = self.root.winfo_containing(x, y)
            except Exception:
                under_pointer = None
            if not self._is_descendant_of(under_pointer, area_widget):
                return
            delta = self._wheel_delta(event)
            if not delta:
                return "break"
            try:
                scroll_target.yview_scroll(delta, "units")
            except Exception:
                pass
            return "break"

        self.root.bind_all("<MouseWheel>", _on_wheel, add="+")
        self.root.bind_all("<Button-4>", _on_wheel, add="+")
        self.root.bind_all("<Button-5>", _on_wheel, add="+")

    def _bind_paste_widget(self, widget: tk.Widget) -> None:
        def _paste(_event=None, w=widget):
            try:
                state = str(w.cget("state"))
                if state in ("disabled", "readonly"):
                    return "break"
            except Exception:
                pass
            try:
                text = self.root.clipboard_get()
            except Exception:
                return "break"
            if not text:
                return "break"
            try:
                if hasattr(w, "selection_present") and w.selection_present():
                    try:
                        w.delete("sel.first", "sel.last")
                    except Exception:
                        pass
            except Exception:
                pass
            try:
                w.insert(tk.INSERT, text)
                return "break"
            except Exception:
                pass
            try:
                current = ""
                try:
                    current = w.get()
                except Exception:
                    current = ""
                try:
                    idx = w.index(tk.INSERT)
                    new = current[:idx] + text + current[idx:]
                except Exception:
                    new = (current or "") + text
                try:
                    w.delete(0, tk.END)
                    w.insert(0, new)
                    return "break"
                except Exception:
                    pass
                try:
                    w.set(new)
                    return "break"
                except Exception:
                    pass
            except Exception:
                pass
            try:
                w.set(text)
            except Exception:
                pass
            return "break"

        widget.bind("<Control-v>", _paste, add="+")
        widget.bind("<Control-V>", _paste, add="+")
        widget.bind("<Command-v>", _paste, add="+")
        widget.bind("<Command-V>", _paste, add="+")

    def _theme_palette(self) -> dict:
        if self._effective_theme() == "dark":
            return {
                "bg": "#2b2f36",
                "card": "#323741",
                "panel": "#2f343d",
                "border": "#3a4250",
                "card_outline": "#353b46",
                "text": "#e6e9ef",
                "muted": "#b1b7c2",
                "accent": "#6aa8ff",
                "warn": "#f87171",
                "button": "#3a404a",
                "button_active": "#454c57",
                "entry": "#2f343d",
                "entry_focus": "#353b46",
                "tab": "#323741",
                "tab_active": "#3a414d",
                "tab_pill_bg": "#343a43",
                "tab_pill_active": "#3f4652",
                "tab_pill_text": "#d5dae3",
                "tab_pill_text_active": "#ffffff",
                "tab_pill_hover": "#3a414d",
                "tree_bg": "#2f343d",
                "heading_bg": "#343a43",
                "search": "#4b5563",
                "shadow": "#232730",
            }
        return {
            "bg": "#f5f6f8",
            "card": "#ffffff",
            "panel": "#ffffff",
            "border": "#e6e8ec",
            "card_outline": "#e6e8ec",
            "text": "#1b1f23",
            "muted": "#6b7280",
            "accent": "#2563eb",
            "warn": "#dc2626",
            "button": "#f1f3f5",
            "button_active": "#e5e7eb",
            "entry": "#f8fafc",
            "entry_focus": "#eef2f7",
            "tab": "#f1f3f5",
            "tab_active": "#ffffff",
            "tab_pill_bg": "#e6e9ef",
            "tab_pill_active": "#dbeafe",
            "tab_pill_text": "#1b1f23",
            "tab_pill_text_active": "#1b1f23",
            "tab_pill_hover": "#dfe3ea",
            "tree_bg": "#ffffff",
            "heading_bg": "#f1f3f5",
            "search": "#ffec99",
            "shadow": "#e5e7eb",
        }

    def _apply_theme(self) -> None:
        colors = self._theme_palette()
        self._help_search_color = colors["search"]
        try:
            if self.theme_name == "system":
                ctk.set_appearance_mode("System")
            else:
                ctk.set_appearance_mode("Dark" if self.theme_name == "dark" else "Light")
        except Exception:
            pass

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(
            ".",
            background=colors["bg"],
            foreground=colors["text"],
            bordercolor=colors["bg"],
            darkcolor=colors["bg"],
            lightcolor=colors["bg"],
            troughcolor=colors["panel"],
        )
        style.configure("TFrame", background=colors["bg"])
        style.configure("TLabel", background=colors["bg"], foreground=colors["text"])
        style.configure("Card.TLabel", background=colors["card"], foreground=colors["text"])
        style.configure("TLabelFrame", background=colors["bg"], foreground=colors["text"])
        style.configure("TLabelFrame.Label", background=colors["bg"], foreground=colors["text"])
        style.configure("Card.TCheckbutton", background=colors["card"], foreground=colors["text"])
        style.configure(
            "TButton",
            background=colors["button"],
            foreground=colors["text"],
            borderwidth=0,
            relief="flat",
            padding=(10, 6),
        )
        style.map("TButton", background=[("active", colors["button_active"])])
        style.configure(
            "TEntry",
            fieldbackground=colors["entry"],
            foreground=colors["text"],
            borderwidth=0,
            relief="flat",
            padding=(6, 4),
        )
        style.configure(
            "TCombobox",
            fieldbackground=colors["entry"],
            foreground=colors["text"],
            borderwidth=0,
            relief="flat",
            padding=(6, 4),
            arrowsize=12,
            arrowcolor=colors["muted"],
            darkcolor=colors["entry"],
            lightcolor=colors["entry"],
            bordercolor=colors["entry"],
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", colors["entry"])],
            foreground=[("readonly", colors["text"])],
            selectbackground=[("readonly", colors["entry"])],
            selectforeground=[("readonly", colors["text"])],
        )
        style.map(
            "TEntry",
            fieldbackground=[("focus", colors["entry"])],
            foreground=[("focus", colors["text"])],
        )
        style.configure(
            "TNotebook",
            background=colors["bg"],
            borderwidth=0,
            relief="flat",
            darkcolor=colors["bg"],
            lightcolor=colors["bg"],
            bordercolor=colors["bg"],
        )
        style.configure(
            "Main.TNotebook",
            background=colors["bg"],
            borderwidth=0,
            relief="flat",
            darkcolor=colors["bg"],
            lightcolor=colors["bg"],
            bordercolor=colors["bg"],
        )
        style.configure(
            "TNotebook.Tab",
            background=colors["tab"],
            foreground=colors["text"],
            padding=(12, 6),
            borderwidth=0,
            darkcolor=colors["tab"],
            lightcolor=colors["tab"],
            bordercolor=colors["tab"],
        )
        style.map("TNotebook.Tab", background=[("selected", colors["tab_active"])])
        style.layout("Main.TNotebook.Tab", [])
        style.layout("Main.TNotebook", [("Notebook.client", {"sticky": "nswe"})])
        style.configure(
            "TProgressbar",
            troughcolor=colors["panel"],
            background=colors["accent"],
            bordercolor=colors["border"],
            thickness=6,
        )
        style.configure(
            "Treeview",
            background=colors["card"],
            fieldbackground=colors["card"],
            foreground=colors["text"],
            rowheight=26,
            borderwidth=0,
            relief="flat",
            darkcolor=colors["card"],
            lightcolor=colors["card"],
            bordercolor=colors["card"],
        )
        style.map(
            "Treeview",
            background=[("selected", colors["accent"])],
            foreground=[("selected", "#ffffff")],
        )
        style.configure(
            "Treeview.Heading",
            background=colors["heading_bg"],
            foreground=colors["text"],
            relief="flat",
            borderwidth=0,
            padding=(8, 6),
            darkcolor=colors["heading_bg"],
            lightcolor=colors["heading_bg"],
            bordercolor=colors["heading_bg"],
        )
        style.map(
            "Treeview.Heading",
            background=[("active", colors["tab_active"])],
        )
        style.configure(
            "TScrollbar",
            background=colors["button"],
            troughcolor=colors["bg"],
            bordercolor=colors["bg"],
            arrowcolor=colors["muted"],
            darkcolor=colors["bg"],
            lightcolor=colors["bg"],
            relief="flat",
        )
        style.map(
            "TScrollbar",
            background=[("active", colors["button_active"])],
            arrowcolor=[("active", colors["text"])],
        )

        self.root.configure(bg=colors["bg"])
        if hasattr(self, "action_log"):
            self.action_log.configure(
                bg=colors["card"],
                fg=colors["text"],
                insertbackground=colors["text"],
                relief="flat",
                bd=0,
                highlightthickness=0,
            )
            self._configure_log_tags(self.action_log)
        if hasattr(self, "log"):
            self.log.configure(
                bg=colors["card"],
                fg=colors["text"],
                insertbackground=colors["text"],
                relief="flat",
                bd=0,
                highlightthickness=0,
            )
            self._configure_log_tags(self.log)
        if hasattr(self, "live_log"):
            self.live_log.configure(
                bg=colors["card"],
                fg=colors["text"],
                insertbackground=colors["text"],
                relief="flat",
                bd=0,
                highlightthickness=0,
            )
            self._configure_log_tags(self.live_log)
        if self.live_window is not None and self.live_window.winfo_exists():
            try:
                self.live_window.configure(bg=colors["bg"])
            except Exception:
                pass
            self._refresh_live_charts()
        for ip, view in list(self.live_views.items()):
            window = view.get("window")
            if window is None or not window.winfo_exists():
                self.live_views.pop(ip, None)
                continue
            try:
                window.configure(bg=colors["bg"])
            except Exception:
                pass
            log_widget = view.get("log")
            if log_widget is not None:
                try:
                    log_widget.configure(
                        bg=colors["card"],
                        fg=colors["text"],
                        insertbackground=colors["text"],
                        relief="flat",
                        bd=0,
                        highlightthickness=0,
                    )
                    self._configure_log_tags(log_widget)
                except Exception:
                    pass
            self._refresh_live_view_charts(ip)
        if hasattr(self, "tree"):
            try:
                self.tree.configure(
                    highlightbackground=colors["bg"],
                    highlightcolor=colors["bg"],
                )
            except Exception:
                pass
        if hasattr(self, "help_texts"):
            for text in self.help_texts.values():
                text.configure(
                    bg=colors["card"],
                    fg=colors["text"],
                    insertbackground=colors["text"],
                    relief="flat",
                    bd=0,
                    highlightthickness=0,
                )
                text.tag_configure("subhead", foreground=colors["accent"])
                text.tag_configure("warn", foreground=colors["warn"])
                text.tag_configure("muted", foreground=colors["muted"])
                text.tag_configure("qa", foreground=colors["accent"])
        for name in ("whitelist_text", "blacklist_text"):
            widget = getattr(self, name, None)
            if widget is None:
                continue
            try:
                widget.configure(
                    bg=colors["entry"],
                    fg=colors["text"],
                    insertbackground=colors["text"],
                    relief="flat",
                    bd=0,
                    highlightthickness=1,
                    highlightbackground=colors["border"],
                    highlightcolor=colors["accent"],
                )
            except Exception:
                pass
        if self._cards:
            self._cards = [card for card in self._cards if card["canvas"].winfo_exists()]
            for card in self._cards:
                canvas = card["canvas"]
                inner = card["inner"]
                content = card.get("content")
                canvas.configure(bg=colors["bg"])
                inner.configure(bg=colors["card"])
                if content:
                    content.configure(bg=colors["card"])
                card["fill"] = colors["card"]
                card["outline"] = colors.get("card_outline", colors["border"])
                title = card.get("title")
                if title:
                    title.configure(bg=colors["card"], fg=colors["text"])
                self._draw_card(card)
        if self._ctk_widgets:
            self._ctk_widgets = [
                (widget, kind)
                for widget, kind in self._ctk_widgets
                if hasattr(widget, "winfo_exists") and widget.winfo_exists()
            ]
            for widget, kind in self._ctk_widgets:
                try:
                    bg_color = self._ctk_parent_bg(widget.master)
                except Exception:
                    bg_color = colors["bg"]
                if kind == "button":
                    widget.configure(
                        fg_color=colors["button"],
                        hover_color=colors["button_active"],
                        text_color=colors["text"],
                        corner_radius=10,
                        border_width=0,
                        bg_color=bg_color,
                    )
                elif kind == "entry":
                    widget.configure(
                        fg_color=colors["entry"],
                        text_color=colors["text"],
                        border_width=2,
                        corner_radius=8,
                        bg_color=bg_color,
                        border_color=colors["border"],
                    )
                    if hasattr(widget, "_netscope_border_color"):
                        widget._netscope_border_color = colors["border"]
                        widget._netscope_focus_color = colors["accent"]
                elif kind == "optionmenu":
                    widget.configure(
                        fg_color=colors["entry"],
                        button_color=colors["entry"],
                        button_hover_color=colors["entry_focus"],
                        text_color=colors["text"],
                        dropdown_fg_color=colors["card"],
                        dropdown_hover_color=colors["button_active"],
                        dropdown_text_color=colors["text"],
                        corner_radius=8,
                        bg_color=bg_color,
                    )
                elif kind == "optionmenu_border":
                    use_border = getattr(widget, "_netscope_use_border", True)
                    widget.configure(
                        fg_color=colors["border"] if use_border else bg_color,
                        bg_color=bg_color,
                        corner_radius=10,
                    )
                    if hasattr(widget, "_netscope_border_color"):
                        widget._netscope_border_color = colors["border"]
                        widget._netscope_focus_color = colors["accent"]
                    if hasattr(widget, "_netscope_sep"):
                        widget._netscope_sep_color = colors["border"]
                        widget._netscope_sep_focus = colors["accent"]
                        try:
                            widget._netscope_sep.configure(fg_color=colors["border"])
                        except Exception:
                            pass
                elif kind == "combobox":
                    widget.configure(
                        fg_color=colors["entry"],
                        text_color=colors["text"],
                        button_color=colors["entry"],
                        button_hover_color=colors["entry_focus"],
                        dropdown_fg_color=colors["card"],
                        dropdown_hover_color=colors["button_active"],
                        dropdown_text_color=colors["text"],
                        corner_radius=6,
                        bg_color=bg_color,
                    )
                    if hasattr(widget, "_netscope_border_color"):
                        widget._netscope_border_color = colors["border"]
                        widget._netscope_focus_color = colors["accent"]
                        self._ctk_safe_configure(widget, border_color=colors["border"])
                    if bool(getattr(widget, "_netscope_readonly", False)):
                        self._ctk_safe_configure(widget, state="readonly")
                elif kind == "checkbox":
                    widget.configure(
                        fg_color=colors["accent"],
                        border_color=colors["border"],
                        text_color=colors["text"],
                        hover_color=colors["accent"],
                        corner_radius=4,
                        bg_color=bg_color,
                    )
                elif kind == "scrollbar":
                    widget.configure(
                        fg_color=bg_color,
                        button_color=colors["muted"],
                        button_hover_color=colors["text"],
                        corner_radius=10,
                        bg_color=bg_color,
                    )
        if hasattr(self, "action_canvas"):
            self.action_canvas.configure(bg=colors["bg"])
        if hasattr(self, "settings_canvas"):
            self.settings_canvas.configure(bg=colors["bg"])
        if hasattr(self, "tab_bar"):
            self.tab_bar.configure(fg_color=colors["bg"])
            self._update_tab_buttons()
        if hasattr(self, "help_tab_bar"):
            self.help_tab_bar.configure(fg_color=colors["bg"])
            self._update_help_tab_buttons()
        if hasattr(self, "help_logo"):
            self.help_logo.configure(bg=colors["bg"])
            self.help_logo.delete("all")
            self.help_logo.create_oval(2, 2, 26, 26, fill=colors["accent"], outline="")
            self.help_logo.create_text(
                14, 14, text="NS", fill="white", font=("TkDefaultFont", 9, "bold")
            )
        if hasattr(self, "admin_action_button"):
            self._sync_admin_settings_button()
        self._refresh_auto_button_widths()
        if hasattr(self, "help_toolbar"):
            self._layout_help_toolbar()
        self._update_pcap_status_line()
        try:
            self.root.configure(fg_color=colors["bg"])
        except Exception:
            pass

    def _build_ui(self) -> None:
        self.root.geometry("1100x700")
        self.root.minsize(760, 560)

        self.tab_bar = ctk.CTkFrame(self.root, fg_color=self._theme_palette()["bg"], corner_radius=0)
        self.tab_bar.pack(fill=tk.X, padx=12, pady=(8, 0))

        self.notebook = ttk.Notebook(self.root, style="Main.TNotebook")
        try:
            self.notebook.configure(borderwidth=0, relief="flat")
        except Exception:
            pass
        self.notebook.pack(fill=tk.BOTH, expand=True)

        self.tab_search = ttk.Frame(self.notebook, padding=10)
        self.tab_actions = ttk.Frame(self.notebook, padding=10)
        self.tab_settings = ttk.Frame(self.notebook, padding=10)
        self.tab_help = ttk.Frame(self.notebook, padding=10)
        self.tab_logs = ttk.Frame(self.notebook, padding=10)

        self.notebook.add(self.tab_search, text=self._t("tab_search"))
        self.notebook.add(self.tab_actions, text=self._t("tab_actions"))
        self.notebook.add(self.tab_settings, text=self._t("tab_settings"))
        self.notebook.add(self.tab_help, text=self._t("tab_help"))
        self.notebook.add(self.tab_logs, text=self._t("tab_logs"))
        self._register_tab(self.tab_search, "tab_search")
        self._register_tab(self.tab_actions, "tab_actions")
        self._register_tab(self.tab_settings, "tab_settings")
        self._register_tab(self.tab_help, "tab_help")
        self._register_tab(self.tab_logs, "tab_logs")
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)
        self._init_tab_bar()

        self._build_search_tab()
        self._build_devices_section()
        self._build_actions_tab()
        self._build_settings_tab()
        self._build_help_tab()
        self._build_logs_tab()

    def _build_search_tab(self) -> None:
        top = ttk.Frame(self.tab_search)
        top.pack(fill=tk.X)

        self.label_cidr = ttk.Label(top)
        self._bind_text(self.label_cidr, "label_cidr")
        self.label_cidr.pack(side=tk.LEFT)
        saved_cidr = str(self.app_settings.get("cidr", "")).strip()
        cidr_default = saved_cidr or self.cfg["discovery"]["scan_subnet"]
        self.cidr_var = tk.StringVar(value=cidr_default)
        self.cidr_entry = self._ctk_entry(top, self.cidr_var, width=160)
        self.cidr_entry.pack(side=tk.LEFT, padx=6)

        self.label_profile = ttk.Label(top)
        self._bind_text(self.label_profile, "label_profile")
        self.label_profile.pack(side=tk.LEFT, padx=(10, 0))
        self.mode_var = tk.StringVar(value=self._profile_label(self.profile_code))
        self.mode_combo_border, self.mode_combo = self._ctk_optionmenu_border(
            top,
            variable=self.mode_var,
            values=list(self._profile_labels().values()),
            command=self._on_profile_changed,
            width=150,
        )
        self.mode_combo_border.pack(side=tk.LEFT, padx=6)

        self.scan_button = self._ctk_button(top, "button_scan", command=self.on_scan)
        self.scan_button.pack(side=tk.LEFT, padx=8)
        self.refresh_button = self._ctk_button(
            top, "button_refresh_ifaces", command=self._refresh_interfaces
        )
        self.refresh_button.pack(side=tk.LEFT)

        self.search_status = ttk.Label(self.tab_search, text=self._t("status_ready"))
        self.search_status.pack(anchor=tk.W, pady=(10, 0))
        self._set_search_status("status_ready")

        self.info_label = ttk.Label(self.tab_search, text=self._t("info_profile"))
        self.info_label.pack(anchor=tk.W, pady=(6, 0))

        self.analysis_progress_frame = ttk.Frame(self.tab_search)
        self.analysis_progress_frame.pack(fill=tk.X, pady=(8, 0))
        self.analysis_progress_frame.columnconfigure(0, weight=1)
        self.analysis_progress = ttk.Progressbar(
            self.analysis_progress_frame, mode="indeterminate"
        )
        self.analysis_progress.grid(row=0, column=0, sticky="ew")
        self.analysis_progress.grid_remove()

    def _build_settings_tab(self) -> None:
        container = ttk.Frame(self.tab_settings)
        container.pack(fill=tk.BOTH, expand=True)

        self.settings_info_label = ttk.Label(
            container,
            text=self._t("settings_file_fmt", path=self.settings_path),
        )
        self.settings_info_label.pack(anchor=tk.W)

        body = ttk.Frame(container)
        body.pack(fill=tk.BOTH, expand=True, pady=(6, 0))
        body.columnconfigure(0, weight=1)
        body.rowconfigure(0, weight=1)

        self.settings_canvas = tk.Canvas(body, highlightthickness=0, bd=0)
        settings_scroll = self._ctk_scrollbar(body, command=self.settings_canvas.yview)
        self.settings_content = ttk.Frame(self.settings_canvas)
        self.settings_content.columnconfigure(0, weight=1)

        self.settings_content.bind(
            "<Configure>",
            lambda _e: self.settings_canvas.configure(
                scrollregion=self.settings_canvas.bbox("all")
            ),
        )
        settings_window = self.settings_canvas.create_window(
            (0, 0), window=self.settings_content, anchor="nw"
        )

        def _sync_settings_width(event):
            self.settings_canvas.itemconfigure(settings_window, width=event.width)

        self.settings_canvas.bind("<Configure>", _sync_settings_width)
        self.settings_canvas.configure(yscrollcommand=settings_scroll.set)
        self.settings_canvas.grid(row=0, column=0, sticky="nsew")
        settings_scroll.grid(row=0, column=1, sticky="ns", padx=(6, 0))
        self._bind_mousewheel_widget(self.settings_canvas)
        self._bind_mousewheel_area(body, self.settings_canvas)

        ui_frame, ui_card = self._create_card(
            self.settings_content, title_key="settings_ui_title", padding=8, radius=12
        )
        ui_card.pack(fill=tk.X, pady=(0, 8))
        ui_frame.columnconfigure(1, weight=0)

        self.label_language = ttk.Label(
            ui_frame, text=self._t("label_language"), style="Card.TLabel"
        )
        self._bind_text(self.label_language, "label_language")
        self.label_language.grid(row=0, column=0, sticky="w", padx=8, pady=4)
        self.lang_var = tk.StringVar(
            value=self._lang_labels().get(self.lang, self._t("lang_ru"))
        )
        self.lang_combo_border, self.lang_combo = self._ctk_optionmenu_border(
            ui_frame,
            variable=self.lang_var,
            values=list(self._lang_labels().values()),
            command=self._on_language_changed,
            width=180,
        )
        self.lang_combo_border.grid(row=0, column=1, sticky="w", padx=(6, 8), pady=4)

        self.label_theme = ttk.Label(
            ui_frame, text=self._t("label_theme"), style="Card.TLabel"
        )
        self._bind_text(self.label_theme, "label_theme")
        self.label_theme.grid(row=1, column=0, sticky="w", padx=8, pady=4)
        self.theme_var = tk.StringVar(
            value=self._theme_labels().get(self.theme_name, self._t("theme_light"))
        )
        self.theme_combo_border, self.theme_combo = self._ctk_optionmenu_border(
            ui_frame,
            variable=self.theme_var,
            values=list(self._theme_labels().values()),
            command=self._on_theme_changed,
            width=180,
        )
        self.theme_combo_border.grid(row=1, column=1, sticky="w", padx=(6, 8), pady=4)

        self.label_scale = ttk.Label(
            ui_frame, text=self._t("label_scale"), style="Card.TLabel"
        )
        self._bind_text(self.label_scale, "label_scale")
        self.label_scale.grid(row=2, column=0, sticky="w", padx=8, pady=4)
        self.scale_values = list(range(50, 201, 10))
        self.scale_var = tk.StringVar(value=self._scale_label(self.scale_percent))
        self.scale_combo_border, self.scale_combo = self._ctk_optionmenu_border(
            ui_frame,
            variable=self.scale_var,
            values=[self._scale_label(v) for v in self.scale_values],
            command=self._on_scale_changed,
            width=120,
        )
        self.scale_combo_border.grid(row=2, column=1, sticky="w", padx=(6, 8), pady=4)

        self.label_speed_unit = ttk.Label(
            ui_frame, text=self._t("label_speed_unit"), style="Card.TLabel"
        )
        self._bind_text(self.label_speed_unit, "label_speed_unit")
        self.label_speed_unit.grid(row=3, column=0, sticky="w", padx=8, pady=4)
        self.speed_unit_var = tk.StringVar(
            value=self._speed_unit_label(self.traffic_speed_unit)
        )
        self.speed_unit_combo_border, self.speed_unit_combo = self._ctk_optionmenu_border(
            ui_frame,
            variable=self.speed_unit_var,
            values=list(self._speed_unit_labels().values()),
            command=self._on_speed_unit_changed,
            width=120,
        )
        self.speed_unit_combo_border.grid(
            row=3, column=1, sticky="w", padx=(6, 8), pady=4
        )

        self.admin_action_button = self._ctk_button(
            ui_frame, "button_admin", command=self._request_admin_rights
        )
        self.admin_action_button.grid(
            row=4,
            column=0,
            columnspan=2,
            sticky="w",
            padx=8,
            pady=(10, 6),
        )
        self.restart_app_button = self._ctk_button(
            ui_frame, "button_restart", command=self._restart_application
        )
        self.restart_app_button.grid(
            row=5,
            column=0,
            columnspan=2,
            sticky="w",
            padx=8,
            pady=(0, 6),
        )
        self._sync_admin_settings_button()

        scheduler_cfg = self.app_settings.get("scheduler", {})
        alerts_cfg = self.app_settings.get("alerts", {})
        lists_cfg = self.app_settings.get("access_lists", {})
        reports_cfg = self.app_settings.get("reports", {})

        scheduler_frame, scheduler_card = self._create_card(
            self.settings_content, title_key="settings_scheduler_title", padding=8, radius=12
        )
        scheduler_card.pack(fill=tk.X, pady=(0, 8))
        scheduler_frame.columnconfigure(1, weight=0)
        scheduler_frame.columnconfigure(2, weight=0)
        self.scheduler_enabled_var = tk.BooleanVar(
            value=bool(scheduler_cfg.get("enabled", False))
        )
        self.scheduler_enabled_chk = self._ctk_checkbox(
            scheduler_frame,
            "scheduler_enabled",
            self.scheduler_enabled_var,
            command=self._on_scheduler_toggle,
        )
        self.scheduler_enabled_chk.grid(row=0, column=0, sticky="w", padx=8, pady=4)
        self.scheduler_interval_label = ttk.Label(
            scheduler_frame, text=self._t("scheduler_interval_min"), style="Card.TLabel"
        )
        self._bind_text(self.scheduler_interval_label, "scheduler_interval_min")
        self.scheduler_interval_label.grid(row=1, column=0, sticky="w", padx=8, pady=4)
        interval_min = scheduler_cfg.get("interval_min", 15)
        try:
            interval_value = max(1, min(1440, int(interval_min)))
        except Exception:
            interval_value = 15
        interval_values = ["1", "5", "10", "15", "30", "60", "120", "240"]
        if str(interval_value) not in interval_values:
            interval_values.append(str(interval_value))
            interval_values = sorted(interval_values, key=lambda item: int(item))
        self.scheduler_interval_var = tk.StringVar(value=str(interval_value))
        self.scheduler_interval_combo_border, self.scheduler_interval_combo = self._ctk_optionmenu_border(
            scheduler_frame,
            variable=self.scheduler_interval_var,
            values=interval_values,
            width=120,
        )
        self.scheduler_interval_combo_border.grid(row=1, column=1, sticky="w", padx=(6, 8), pady=4)
        self.scheduler_apply_button = self._ctk_button(
            scheduler_frame,
            "scheduler_apply",
            command=self.on_apply_scheduler,
            width=140,
        )
        self.scheduler_apply_button.grid(row=0, column=2, sticky="w", padx=8, pady=4)
        self.scheduler_now_button = self._ctk_button(
            scheduler_frame,
            "scheduler_run_now",
            command=self.on_scheduler_scan_now,
            width=140,
        )
        self.scheduler_now_button.grid(row=1, column=2, sticky="w", padx=8, pady=4)
        self.scheduler_status_label = ttk.Label(scheduler_frame, text="", style="Card.TLabel")
        self.scheduler_status_label.grid(row=2, column=0, columnspan=3, sticky="w", padx=8, pady=(2, 2))

        alerts_frame, alerts_card = self._create_card(
            self.settings_content, title_key="settings_alerts_title", padding=8, radius=12
        )
        alerts_card.pack(fill=tk.X, pady=(0, 8))
        alerts_frame.columnconfigure(0, weight=1)
        alerts_frame.columnconfigure(1, weight=1)
        self.alerts_enabled_var = tk.BooleanVar(value=bool(alerts_cfg.get("enabled", True)))
        self.alerts_enabled_chk = self._ctk_checkbox(
            alerts_frame,
            "alerts_enabled",
            self.alerts_enabled_var,
            command=self._on_alerts_enabled_changed,
        )
        self.alerts_enabled_chk.grid(row=0, column=0, sticky="w", padx=8, pady=4)

        self.alert_rule_vars = {
            "new": tk.BooleanVar(value=bool(alerts_cfg.get("new", True))),
            "removed": tk.BooleanVar(value=bool(alerts_cfg.get("removed", True))),
            "mac_change": tk.BooleanVar(value=bool(alerts_cfg.get("mac_change", True))),
            "ports_change": tk.BooleanVar(value=bool(alerts_cfg.get("ports_change", True))),
            "type_change": tk.BooleanVar(value=bool(alerts_cfg.get("type_change", False))),
            "risk_ports": tk.BooleanVar(value=bool(alerts_cfg.get("risk_ports", True))),
            "unknown_device": tk.BooleanVar(value=bool(alerts_cfg.get("unknown_device", True))),
            "blacklist": tk.BooleanVar(value=bool(alerts_cfg.get("blacklist", True))),
        }
        self.alert_rule_widgets: list[ctk.CTkCheckBox] = []
        rule_layout = [
            ("alert_rule_new", "new"),
            ("alert_rule_removed", "removed"),
            ("alert_rule_mac", "mac_change"),
            ("alert_rule_ports", "ports_change"),
            ("alert_rule_type", "type_change"),
            ("alert_rule_risk", "risk_ports"),
            ("alert_rule_unknown", "unknown_device"),
            ("alert_rule_blacklist", "blacklist"),
        ]
        for idx, (text_key, rule_key) in enumerate(rule_layout, start=1):
            row = 1 + (idx - 1) // 2
            col = (idx - 1) % 2
            chk = self._ctk_checkbox(
                alerts_frame,
                text_key,
                self.alert_rule_vars[rule_key],
                command=self._on_alert_rule_changed,
            )
            chk.grid(row=row, column=col, sticky="w", padx=8, pady=3)
            self.alert_rule_widgets.append(chk)
        self._apply_alert_rules_enabled_state()

        lists_frame, lists_card = self._create_card(
            self.settings_content, title_key="settings_lists_title", padding=8, radius=12
        )
        lists_card.pack(fill=tk.X, pady=(0, 8))
        lists_frame.columnconfigure(0, weight=1)
        lists_frame.columnconfigure(1, weight=1)
        whitelist_values = lists_cfg.get("whitelist", [])
        blacklist_values = lists_cfg.get("blacklist", [])
        if isinstance(whitelist_values, str):
            whitelist_text = whitelist_values
        else:
            whitelist_text = "\n".join(str(item) for item in whitelist_values if str(item).strip())
        if isinstance(blacklist_values, str):
            blacklist_text = blacklist_values
        else:
            blacklist_text = "\n".join(str(item) for item in blacklist_values if str(item).strip())

        self.whitelist_label = ttk.Label(
            lists_frame, text=self._t("label_whitelist"), style="Card.TLabel"
        )
        self._bind_text(self.whitelist_label, "label_whitelist")
        self.whitelist_label.grid(row=0, column=0, sticky="w", padx=8, pady=(2, 2))
        self.blacklist_label = ttk.Label(
            lists_frame, text=self._t("label_blacklist"), style="Card.TLabel"
        )
        self._bind_text(self.blacklist_label, "label_blacklist")
        self.blacklist_label.grid(row=0, column=1, sticky="w", padx=8, pady=(2, 2))
        self.whitelist_text = tk.Text(lists_frame, height=4, wrap=tk.WORD)
        self.whitelist_text.grid(row=1, column=0, sticky="nsew", padx=8, pady=2)
        self.whitelist_text.insert("1.0", whitelist_text)
        self.blacklist_text = tk.Text(lists_frame, height=4, wrap=tk.WORD)
        self.blacklist_text.grid(row=1, column=1, sticky="nsew", padx=8, pady=2)
        self.blacklist_text.insert("1.0", blacklist_text)
        self._bind_paste_widget(self.whitelist_text)
        self._bind_paste_widget(self.blacklist_text)
        self._bind_mousewheel_widget(self.whitelist_text)
        self._bind_mousewheel_widget(self.blacklist_text)
        self.access_lists_hint = ttk.Label(
            lists_frame, text=self._t("access_lists_hint"), style="Card.TLabel"
        )
        self._bind_text(self.access_lists_hint, "access_lists_hint")
        self.access_lists_hint.grid(row=2, column=0, columnspan=2, sticky="w", padx=8, pady=(2, 2))

        reports_frame, reports_card = self._create_card(
            self.settings_content, title_key="settings_reports_title", padding=8, radius=12
        )
        reports_card.pack(fill=tk.X, pady=(0, 8))
        reports_frame.columnconfigure(1, weight=1)
        reports_frame.columnconfigure(2, weight=0)
        self.reports_auto_var = tk.BooleanVar(
            value=bool(reports_cfg.get("auto_after_scan", False))
        )
        self.reports_auto_chk = self._ctk_checkbox(
            reports_frame,
            "reports_auto_scan",
            self.reports_auto_var,
            command=lambda: self._save_app_settings(show_status=False),
        )
        self.reports_auto_chk.grid(row=0, column=0, columnspan=3, sticky="w", padx=8, pady=4)
        self.reports_dir_label = ttk.Label(
            reports_frame, text=self._t("reports_dir"), style="Card.TLabel"
        )
        self._bind_text(self.reports_dir_label, "reports_dir")
        self.reports_dir_label.grid(row=1, column=0, sticky="w", padx=8, pady=4)
        reports_dir_saved = str(reports_cfg.get("dir", "")).strip()
        self.reports_dir_var = tk.StringVar(value=reports_dir_saved or default_reports_dir())
        self.reports_dir_entry = self._ctk_entry(reports_frame, self.reports_dir_var)
        self.reports_dir_entry.grid(row=1, column=1, sticky="ew", padx=8, pady=4)
        self.reports_open_button = self._ctk_button(
            reports_frame,
            "reports_open_dir",
            command=self.on_open_reports_dir,
            width=150,
        )
        self.reports_open_button.grid(row=1, column=2, sticky="w", padx=8, pady=4)
        self.reports_generate_button = self._ctk_button(
            reports_frame,
            "reports_generate",
            command=self.on_generate_report,
            width=150,
        )
        self.reports_generate_button.grid(row=2, column=2, sticky="w", padx=8, pady=4)

        self._build_notify_section(self.settings_content)
        self._update_scheduler_status_label()

    def _build_help_tab(self) -> None:
        colors = self._theme_palette()
        lang = self.lang

        def L(ru: str, en: str) -> str:
            return en if lang == "en" else ru

        header = ttk.Frame(self.tab_help)
        header.pack(fill=tk.X, pady=(0, 6))

        logo = tk.Canvas(
            header, width=28, height=28, highlightthickness=0, bg=colors["bg"]
        )
        logo.pack(side=tk.LEFT)
        logo.create_oval(2, 2, 26, 26, fill=colors["accent"], outline="")
        logo.create_text(14, 14, text="NS", fill="white", font=("TkDefaultFont", 9, "bold"))
        self.help_logo = logo
        self.help_header_label = ttk.Label(
            header, text=self._t("help_title"), font=("TkDefaultFont", 11, "bold")
        )
        self._bind_text(self.help_header_label, "help_title")
        self.help_header_label.pack(side=tk.LEFT, padx=8)

        toolbar = ttk.Frame(self.tab_help)
        toolbar.pack(fill=tk.X)
        self.help_toolbar = toolbar
        toolbar.columnconfigure(1, weight=1)
        toolbar.columnconfigure(5, weight=1)

        self.help_search_label = ttk.Label(toolbar, text=self._t("help_search"))
        self._bind_text(self.help_search_label, "help_search")
        self.help_search_label.grid(row=0, column=0, sticky="w", padx=(0, 4), pady=2)
        self.help_search_var = tk.StringVar()
        self.help_search_entry = self._ctk_entry(toolbar, self.help_search_var, width=220)
        self.help_search_entry.grid(row=0, column=1, sticky="ew", padx=6, pady=2)
        self.help_find_button = self._ctk_button(toolbar, "help_find", command=self._help_search)
        self.help_find_button.grid(row=0, column=2, sticky="w", padx=4, pady=2)
        self.help_next_button = self._ctk_button(
            toolbar, "help_next", command=lambda: self._help_search(next_match=True)
        )
        self.help_next_button.grid(row=0, column=3, sticky="w", padx=4, pady=2)
        self.help_reset_button = self._ctk_button(
            toolbar, "help_reset", command=self._help_clear_search
        )
        self.help_reset_button.grid(row=0, column=4, sticky="w", padx=4, pady=2)

        self.help_copy_button = self._ctk_button(
            toolbar, "help_copy_tab", command=self._help_copy_current
        )
        self.help_copy_button.grid(row=0, column=7, sticky="e", padx=4, pady=2)
        self.help_save_button = self._ctk_button(
            toolbar, "help_save_tab", command=self._help_save_current
        )
        self.help_save_button.grid(row=0, column=6, sticky="e", padx=4, pady=2)
        toolbar.bind("<Configure>", self._layout_help_toolbar)
        self._layout_help_toolbar()

        self.help_search_entry.bind("<Return>", lambda _e: self._help_search())

        self.help_tab_bar = ctk.CTkFrame(
            self.tab_help, fg_color=colors["bg"], corner_radius=0
        )
        self.help_tab_bar.pack(fill=tk.X, padx=8, pady=(6, 0))

        self.help_notebook = ttk.Notebook(self.tab_help, style="Main.TNotebook")
        self.help_notebook.pack(fill=tk.BOTH, expand=True, pady=(6, 0))
        self.help_notebook.bind("<<NotebookTabChanged>>", self._on_help_tab_changed)

        self.help_texts: dict[str, tk.Text] = {}
        self.help_tab_to_key: dict[str, str] = {}
        self.help_key_to_tab: dict[str, str] = {}
        self.help_tab_order: list[str] = []
        self.help_tab_labels: dict[str, str] = {}
        self.help_search_results: list[tuple[str, str, str]] = []
        self.help_search_index = -1

        base_font = tkfont.Font(self.root, family="TkDefaultFont", size=11)
        title_font = tkfont.Font(self.root, family="TkDefaultFont", size=13, weight="bold")
        bold_font = tkfont.Font(self.root, family="TkDefaultFont", size=11, weight="bold")
        italic_font = tkfont.Font(self.root, family="TkDefaultFont", size=11, slant="italic")

        def add_section(key: str, tab: str, title: str, build_content) -> None:
            frame = ttk.Frame(self.help_notebook, padding=10)
            self.help_notebook.add(frame, text=tab)
            self.help_tab_to_key[str(frame)] = key
            self.help_key_to_tab[key] = str(frame)
            self.help_tab_order.append(key)
            self.help_tab_labels[key] = tab

            block, card = self._create_card(frame, padding=8, radius=12, auto_height=False)
            card.pack(fill=tk.BOTH, expand=True)
            block.columnconfigure(0, weight=1)
            block.rowconfigure(0, weight=1)
            text = tk.Text(
                block,
                wrap=tk.WORD,
                height=18,
                bg=colors["card"],
                fg=colors["text"],
                relief="flat",
                borderwidth=0,
            )
            yscroll = self._ctk_scrollbar(block, command=text.yview)
            text.configure(yscrollcommand=yscroll.set)
            text.grid(row=0, column=0, sticky="nsew", padx=(10, 6), pady=10)
            yscroll.grid(row=0, column=1, sticky="ns", padx=(0, 10), pady=10)
            text.configure(font=base_font, insertbackground=colors["text"])
            self._bind_mousewheel_widget(text)
            text.tag_configure("title", font=title_font, spacing1=6, spacing3=6)
            text.tag_configure("bold", font=bold_font)
            text.tag_configure("italic", font=italic_font)
            text.tag_configure(
                "subhead", font=bold_font, foreground=colors["accent"], spacing1=4
            )
            text.tag_configure("warn", font=bold_font, foreground=colors["warn"])
            text.tag_configure("muted", foreground=colors["muted"])
            text.tag_configure("bullet", lmargin1=18, lmargin2=30)
            text.tag_configure("qa", font=bold_font, foreground=colors["accent"])

            def line(parts: list[tuple[str, str | tuple | None]], tag: str | None = None) -> None:
                start = text.index("end-1c")
                for chunk, tag in parts:
                    if tag:
                        text.insert(tk.END, chunk, tag)
                    else:
                        text.insert(tk.END, chunk)
                text.insert(tk.END, "\n")
                if tag:
                    end = text.index("end-1c")
                    text.tag_add(tag, start, end)

            text.insert(tk.END, title + "\n", "title")
            build_content(line)
            text.configure(state="disabled")
            self.help_texts[key] = text

        add_section(
            "overview",
            self._t("help_tab_overview"),
            L("NetScope — назначение и подход", "NetScope — purpose and approach"),
            lambda line: [
                line(
                    [
                        ("NetScope ", "bold"),
                        (
                            L(
                                "— настольный анализатор локальной сети: ",
                                "— a desktop local network analyzer: ",
                            ),
                            None,
                        ),
                        (
                            L(
                                "инвентаризация, диагностика, базовый трафик.",
                                "inventory, diagnostics, basic traffic.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("Для обычного пользователя: ", "For regular users: "), "bold"),
                        (
                            L(
                                "понятные ответы «кто в сети» и «всё ли работает».",
                                "clear answers like “who is on the network” and “is it working”.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("Для сисадмина: ", "For sysadmins: "), "bold"),
                        (
                            L(
                                "технические детали: типы, производители, порты, риски, трафик.",
                                "technical details: types, vendors, ports, risks, traffic.",
                            ),
                            None,
                        ),
                    ]
                ),
                line([(L("Где настройки:", "Where settings live:"), "subhead")]),
                line(
                    [
                        (
                            L(
                                "• Основные — прямо в интерфейсе (вкладка «Настройки»).",
                                "• Basic — in the UI (Settings tab).",
                            ),
                            None,
                        ),
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (L("• Расширенные — файл ", "• Advanced — file "), None),
                        ("configs/default.json", "italic"),
                        (".", None),
                    ],
                    tag="bullet",
                ),
            ],
        )

        add_section(
            "discovery",
            self._t("help_tab_scan"),
            L("Поиск устройств (Discovery)", "Device discovery (Discovery)"),
            lambda line: [
                line(
                    [
                        (L("Что делает:", "What it does:"), "subhead"),
                        (
                            L(
                                "ищет все устройства в локальной сети.",
                                "finds all devices on the local network.",
                            ),
                            None,
                        ),
                    ]
                ),
                line([(L("Поля и рекомендуемые значения:", "Fields & recommended values:"), "subhead")]),
                line(
                    [
                        (L("• CIDR/Подсеть: ", "• Subnet/CIDR: "), "bold"),
                        (L("например ", "e.g. "), None),
                        ("192.168.1.0/24", "italic"),
                        (L("; если не уверены — оставьте ", "; if unsure, keep "), None),
                        ("auto", "italic"),
                        (".", None),
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (L("• Профиль: ", "• Profile: "), "bold"),
                        (L("быстрый / расширенный / тихий.", "fast / extended / quiet."), None),
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (L("  — быстрый: ", "  — fast: "), "bold"),
                        (L("ARP + ping, минимум нагрузки.", "ARP + ping, minimal load."), None),
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (L("  — расширенный: ", "  — extended: "), "bold"),
                        (
                            L(
                                "TCP‑зондирование + nmap/arp-scan, если установлены.",
                                "TCP probing + nmap/arp-scan if installed.",
                            ),
                            None,
                        ),
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (L("  — тихий: ", "  — quiet: "), "bold"),
                        (
                            L(
                                "меньше запросов и ниже параллельность.",
                                "fewer probes and lower concurrency.",
                            ),
                            None,
                        ),
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (L("Технически:", "Technically:"), "subhead"),
                        (
                            L(
                                "ARP-таблица, ping-sweep, TCP‑пробы; опционально nmap/arp-scan.",
                                "ARP table, ping sweep, TCP probes; optionally nmap/arp-scan.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("Зачем:", "Why:"), "subhead"),
                        (
                            L(
                                "один метод часто не видит все устройства, гибрид — видит больше.",
                                "one method often misses devices; a hybrid sees more.",
                            ),
                            None,
                        ),
                    ]
                ),
            ],
        )

        add_section(
            "ident",
            self._t("help_tab_analysis"),
            L("Автоанализ устройств (Identification)", "Auto identification (Identification)"),
            lambda line: [
                line(
                    [
                        (L("Что делает:", "What it does:"), "subhead"),
                        (
                            L(
                                "определяет тип устройства, производителя, имя и риски.",
                                "detects device type, vendor, name and basic risks.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("Источники:", "Sources:"), "subhead"),
                        ("MAC OUI", "italic"),
                        (L(", Reverse DNS, стандартные порты.", ", Reverse DNS, common ports."), None),
                    ]
                ),
                line(
                    [
                        (L("Риски:", "Risks:"), "subhead"),
                        (L("список «опасных» портов берётся из ", "list of risky ports comes from "), None),
                        ("configs/default.json", "italic"),
                        (".", None),
                    ]
                ),
                line(
                    [
                        (L("Производительность:", "Performance:"), "subhead"),
                        (
                            L(
                                "автоанализ работает в лёгком режиме, чтобы не тормозить скан.",
                                "auto-analysis runs in a light mode to keep scans fast.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("Глубже:", "Advanced:"), "subhead"),
                        (
                            L(
                                "порты/таймауты настраиваются в конфиге; при наличии можно использовать внешние сканеры.",
                                "ports/timeouts are configurable; external scanners can be used if installed.",
                            ),
                            None,
                        ),
                    ]
                ),
            ],
        )

        add_section(
            "list",
            self._t("help_tab_list"),
            L("Список устройств", "Device list"),
            lambda line: [
                line([(L("Колонки:", "Columns:"), "subhead")]),
                line(
                    [
                        (
                            L(
                                "• №, IP, Имя, Тип, Производитель, Лок.",
                                "• #, IP, Name, Type, Vendor, Local.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line([(L("Сортировка:", "Sorting:"), "subhead")]),
                line(
                    [
                        (
                            L(
                                "• клик по заголовку (кроме «№»).",
                                "• click a header (except “#”).",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line([(L("Локальный узел:", "Local device:"), "subhead")]),
                line(
                    [
                        (
                            L(
                                "• отображается первым для удобства.",
                                "• shown first for convenience.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line([(L("Выбор:", "Selection:"), "subhead")]),
                line(
                    [
                        (
                            L(
                                "• влияет на действия и экспорт.",
                                "• affects actions and export.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
            ],
        )

        add_section(
            "actions",
            self._t("help_tab_actions"),
            L("Действия с устройствами", "Actions on devices"),
            lambda line: [
                line(
                    [
                        (L("Выбор устройства:", "Device selection:"), "subhead"),
                        (
                            L(
                                "выпадающий список сверху — на него опираются все проверки.",
                                "the dropdown at the top is used by all checks.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        ("Health-check:", "subhead"),
                        (
                            L(
                                "поля DNS и Интернет IP задают цели проверки.",
                                "DNS and Internet IP fields set check targets.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        ("Ping:", "subhead"),
                        (L("проверка доступности (", "reachability check ("), None),
                        ("ICMP", "italic"),
                        (
                            L(
                                "). Кол-во/таймаут настраиваются в ",
                                "). Count/timeout are set in ",
                            ),
                            None,
                        ),
                        ("configs/default.json", "italic"),
                        (".", None),
                    ]
                ),
                line(
                    [
                        (L("Интерфейс:", "Interface:"), "subhead"),
                        (
                            L(
                                "выбор Wi‑Fi/Ethernet, список обновляется кнопкой «Обновить интерфейсы».",
                                "choose Wi‑Fi/Ethernet; list updates via “Refresh interfaces”.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("Скорость:", "Speed:"), "subhead"),
                        (
                            L(
                                "использует поле «Интервал, сек.» для расчёта RX/TX.",
                                "uses “Interval, sec.” to calculate RX/TX.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("Рекомендуемо: ", "Recommended: "), "bold"),
                        (
                            L(
                                "интервал 1–2 сек для текущей нагрузки.",
                                "interval 1–2 sec for current load.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("Срез трафика:", "Traffic slice:"), "subhead"),
                        (
                            L(
                                "поля «Пакеты» и «Промежуток, сек.» — ограничение по кол-ву и времени.",
                                "fields “Packets” and “Duration, sec.” limit by count and time.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("PCAP по IP:", "PCAP by IP:"), "subhead"),
                        (
                            L(
                                "интерфейс + пакеты + промежуток; нужны права администратора.",
                                "interface + packets + duration; admin privileges required.",
                            ),
                            None,
                        ),
                    ]
                ),
                line([(L("Мини‑гайд (что нажимать по шагам):", "Mini guide (step-by-step):"), "subhead")]),
                line(
                    [
                        (
                            L(
                                "1) Выберите устройство сверху.",
                                "1) Select a device in the top dropdown.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (
                            L(
                                "2) Нажмите Health-check, чтобы быстро понять: интернет/DNS/шлюз в порядке или нет.",
                                "2) Run Health-check to quickly verify internet/DNS/gateway.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (
                            L(
                                "3) Если устройство «не отвечает», запустите Ping.",
                                "3) If a device is not responding, run Ping.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (
                            L(
                                "4) Для общей загрузки сети используйте «Скорость» (по интерфейсу).",
                                "4) For overall load, use Interface Speed.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (
                            L(
                                "5) Для поиска «кто грузит канал» используйте «Срез».",
                                "5) To find top bandwidth users, run Traffic Slice.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (
                            L(
                                "6) Для точного анализа выбранного IP используйте PCAP (нужны права администратора).",
                                "6) For deep per-IP analysis, run PCAP (admin rights required).",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line([(L("Варианты использования:", "Usage scenarios:"), "subhead")]),
                line(
                    [
                        (
                            L(
                                "• Интернет «тормозит»: Скорость -> Срез -> PCAP по подозрительному устройству.",
                                "• Slow network: Speed -> Slice -> PCAP on the suspicious device.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (
                            L(
                                "• Пропал доступ к сайту/серверу: Health-check -> Ping нужного устройства -> PCAP.",
                                "• Site/server unreachable: Health-check -> Ping target device -> PCAP.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (
                            L(
                                "• Появилось неизвестное устройство: Поиск+Автоанализ -> проверка имени/типа -> Ping.",
                                "• Unknown device appeared: Scan+Auto analysis -> review name/type -> Ping.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line(
                    [
                        (
                            L(
                                "• Проверка после смены роутера: Поиск устройств -> Health-check -> Срез на основном интерфейсе.",
                                "• After router replacement: Device scan -> Health-check -> Slice on main interface.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
            ],
        )

        add_section(
            "traffic",
            self._t("help_tab_traffic"),
            L("Трафик и скорость", "Traffic and speed"),
            lambda line: [
                line(
                    [
                        (L("Скорость интерфейса:", "Interface speed:"), "subhead"),
                        (
                            L(
                                "показывает общую скорость на интерфейсе, это не «по устройству».",
                                "shows total interface speed; it is not per-device.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("Срез трафика:", "Traffic slice:"), "subhead"),
                        (
                            L(
                                "короткий захват и список самых активных IP (Top talkers).",
                                "short capture and list of most active IPs (top talkers).",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("PCAP по устройству:", "PCAP per device:"), "subhead"),
                        (L("точные пакеты/байты по IP/MAC.", "accurate packets/bytes by IP/MAC."), None),
                    ]
                ),
                line(
                    [
                        (L("Рекомендуемо:", "Recommended:"), "subhead"),
                        (
                            L(
                                "пакеты 100–300, промежуток 3–5 сек (для быстрого среза).",
                                "packets 100–300, duration 3–5 sec (quick slice).",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("Важно:", "Important:"), "warn"),
                        (L(" для PCAP/среза нужны права администратора и ", " admin rights and "), None),
                        ("tcpdump/tshark", "italic"),
                        (".", None),
                    ]
                ),
                line(
                    [
                        (L("Если 0 трафика: ", "If traffic is 0: "), "warn"),
                        (
                            L(
                                "проверьте права, выбранный интерфейс, наличие активного трафика, ",
                                "check privileges, selected interface, active traffic, ",
                            ),
                            None,
                        ),
                        ("SPAN/port mirroring", "italic"),
                        (L(" в коммутируемой сети.", " on switched networks."), None),
                    ]
                ),
            ],
        )

        add_section(
            "settings",
            self._t("help_tab_settings"),
            L("Настройки приложения", "Application settings"),
            lambda line: [
                line(
                    [
                        (L("Где хранится:", "Stored in:"), "subhead"),
                        (L("data/settings.json (CIDR, профиль, уведомления).", "data/settings.json (CIDR, profile, notifications)."), None),
                    ]
                ),
                line(
                    [
                        (L("Расширенные параметры:", "Advanced parameters:"), "subhead"),
                        (L("configs/default.json (таймауты, порты, параллельность).", "configs/default.json (timeouts, ports, concurrency)."), None),
                    ]
                ),
                line(
                    [
                        (L("Уведомления:", "Notifications:"), "subhead"),
                        (L("локальные / Telegram, Bot Token и Chat ID + кнопка «Тест».", "local / Telegram, Bot Token and Chat ID + “Test” button."), None),
                    ]
                ),
            ],
        )

        add_section(
            "notify",
            self._t("help_tab_notify"),
            L("Уведомления", "Notifications"),
            lambda line: [
                line(
                    [
                        (L("Что считается событием:", "What counts as an event:"), "subhead"),
                        (
                            L(
                                "новое устройство, пропало устройство, смена MAC/портов/типа.",
                                "new device, missing device, MAC/ports/type changed.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("Технически:", "Technically:"), "subhead"),
                        (
                            L(
                                "локальные уведомления и Telegram через Bot Token/Chat ID.",
                                "local notifications and Telegram via Bot Token/Chat ID.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("Совет:", "Tip:"), "subhead"),
                        (
                            L(
                                "нажмите «Тест», чтобы проверить, что уведомления доходят.",
                                "click “Test” to verify notifications are delivered.",
                            ),
                            None,
                        ),
                    ]
                ),
            ],
        )

        add_section(
            "export",
            self._t("help_tab_export"),
            L("Экспорт отчётов", "Report export"),
            lambda line: [
                line(
                    [
                        (L("Кнопки:", "Buttons:"), "subhead"),
                        (
                            L(
                                "«Экспорт выбранных» и «Экспорт всех» в списке устройств.",
                                "“Export selected” and “Export all” in the device list.",
                            ),
                            None,
                        ),
                    ]
                ),
                line(
                    [
                        (L("Форматы:", "Formats:"), "subhead"),
                        ("PDF / HTML / JSON / CSV.", None),
                    ]
                ),
                line(
                    [
                        ("PDF:", "subhead"),
                        (L("нужен ", "requires "), None),
                        ("wkhtmltopdf", "italic"),
                        (
                            L(
                                ". После экспорта можно открыть файл сразу.",
                                ". After export you can open the file immediately.",
                            ),
                            None,
                        ),
                    ]
                ),
            ],
        )

        add_section(
            "cheat",
            self._t("help_tab_cheat"),
            L("Шпаргалка (очень коротко)", "Cheat sheet (very short)"),
            lambda line: [
                line([("• " + L("Поиск: находит все устройства.", "Scan: finds all devices."), None)], tag="bullet"),
                line([("• " + L("Автоанализ: тип и производитель.", "Auto analysis: type and vendor."), None)], tag="bullet"),
                line([("• " + L("Ping: проверка связи.", "Ping: connectivity check."), None)], tag="bullet"),
                line([("• " + L("Скорость: загрузка/отправка.", "Speed: download/upload."), None)], tag="bullet"),
                line([("• " + L("Срез трафика: кто нагружает сеть.", "Traffic slice: who loads the network."), None)], tag="bullet"),
                line([("• " + L("PCAP: трафик устройства (нужны права).", "PCAP: device traffic (needs admin)."), None)], tag="bullet"),
                line([("• " + L("Health-check: интернет/DNS/шлюз.", "Health-check: internet/DNS/gateway."), None)], tag="bullet"),
                line([("• " + L("Уведомления: новые/пропавшие устройства.", "Notifications: new/missing devices."), None)], tag="bullet"),
                line([("• " + L("Экспорт: отчёт в PDF/HTML/JSON/CSV.", "Export: report to PDF/HTML/JSON/CSV."), None)], tag="bullet"),
            ],
        )

        add_section(
            "faq",
            self._t("help_tab_faq"),
            L("FAQ — частые вопросы", "FAQ — common questions"),
            lambda line: [
                line([(L("В: Почему «0 трафика»?", "Q: Why is traffic 0?"), "qa")]),
                line(
                    [
                        (
                            L(
                                "О: нет прав, не тот интерфейс, нет активности или нужен SPAN.",
                                "A: no privileges, wrong interface, no activity, or SPAN is required.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line([(L("В: Почему не найдено устройство?", "Q: Why is a device not found?"), "qa")]),
                line(
                    [
                        (
                            L(
                                "О: оно выключено, в другой подсети или не отвечает на ping; попробуйте профиль «расширенный».",
                                "A: it is off, in another subnet, or does not answer ping; try the “extended” profile.",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line([(L("В: Как ускорить поиск?", "Q: How to speed up scanning?"), "qa")]),
                line(
                    [
                        (
                            L(
                                "О: используйте профиль «быстрый» и уменьшите подсеть (CIDR).",
                                "A: use the “fast” profile and narrow the subnet (CIDR).",
                            ),
                            None,
                        )
                    ],
                    tag="bullet",
                ),
                line([(L("В: Где поменять порты/таймауты?", "Q: Where to change ports/timeouts?"), "qa")]),
                line(
                    [
                        (L("О: в файле configs/default.json.", "A: in configs/default.json."), None),
                    ],
                    tag="bullet",
                ),
            ],
        )
        self._init_help_tab_bar()

    def _help_clear_search(self) -> None:
        for text in self.help_texts.values():
            text.configure(state="normal")
            text.tag_remove("search", "1.0", tk.END)
            text.configure(state="disabled")
        self.help_search_results = []
        self.help_search_index = -1

    def _help_clear_highlights(self) -> None:
        for text in self.help_texts.values():
            text.configure(state="normal")
            text.tag_remove("search", "1.0", tk.END)
            text.configure(state="disabled")

    def _help_search(self, next_match: bool = False) -> None:
        query = self.help_search_var.get().strip()
        if not query:
            return
        if not next_match or not self.help_search_results:
            self._help_clear_search()
            results: list[tuple[str, str, str]] = []
            for key, text in self.help_texts.items():
                start = "1.0"
                while True:
                    idx = text.search(query, start, nocase=True, stopindex="end")
                    if not idx:
                        break
                    end = f"{idx}+{len(query)}c"
                    results.append((key, idx, end))
                    start = end
            self.help_search_results = results
            self.help_search_index = -1
        if not self.help_search_results:
            messagebox.showinfo(self._t("msg_search_title"), self._t("msg_search_none"))
            return
        self.help_search_index = (self.help_search_index + 1) % len(
            self.help_search_results
        )
        self._help_clear_highlights()
        key, idx, end = self.help_search_results[self.help_search_index]
        frame = self.help_key_to_tab.get(key)
        if frame:
            self.help_notebook.select(frame)
        text = self.help_texts.get(key)
        if not text:
            return
        text.configure(state="normal")
        text.tag_add("search", idx, end)
        text.tag_configure("search", background=getattr(self, "_help_search_color", "#ffe58f"))
        text.see(idx)
        text.configure(state="disabled")

    def _help_current_text(self) -> str:
        tab_id = self.help_notebook.select()
        key = self.help_tab_to_key.get(tab_id, "")
        text = self.help_texts.get(key)
        if not text:
            return ""
        return text.get("1.0", "end-1c")

    def _help_copy_current(self) -> None:
        text = self._help_current_text()
        if not text:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        messagebox.showinfo(
            self._t("msg_help_title"),
            self._t("msg_help_copied"),
        )

    def _help_save_current(self) -> None:
        text = self._help_current_text()
        if not text:
            return
        path = filedialog.asksaveasfilename(
            title=self._t("msg_save_text_title"),
            defaultextension=".txt",
            filetypes=[
                (self._t("filetype_text"), "*.txt"),
                (self._t("filetype_markdown"), "*.md"),
            ],
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        messagebox.showinfo(
            self._t("msg_help_title"),
            self._t("msg_help_saved_fmt", path=path),
        )

    def _build_notify_section(self, parent: tk.Widget) -> None:
        config = self.app_settings.get("notify", {})
        frame, card = self._create_card(parent, title_key="notify_title", padding=8, radius=12)
        card.pack(fill=tk.X, pady=(8, 0))
        frame.columnconfigure(0, weight=0, minsize=110)
        frame.columnconfigure(1, weight=1)
        frame.columnconfigure(2, weight=0, minsize=160)

        self.notify_local_var = tk.BooleanVar(value=bool(config.get("local_enabled", True)))
        self.notify_telegram_var = tk.BooleanVar(
            value=bool(config.get("telegram_enabled", False))
        )
        self.notify_token_var = tk.StringVar(value=str(config.get("telegram_token", "")))
        self.notify_chat_var = tk.StringVar(
            value=str(config.get("telegram_chat_id", ""))
        )

        self.notify_local_chk = self._ctk_checkbox(frame, "notify_local", self.notify_local_var)
        self.notify_local_chk.grid(row=0, column=0, sticky="w", padx=8, pady=4)
        self.notify_tg_chk = self._ctk_checkbox(frame, "notify_telegram", self.notify_telegram_var)
        self.notify_tg_chk.grid(row=0, column=1, sticky="w", padx=8, pady=4)

        self.notify_token_label = ttk.Label(
            frame, text=self._t("notify_token"), style="Card.TLabel"
        )
        self._bind_text(self.notify_token_label, "notify_token")
        self.notify_token_label.grid(row=1, column=0, sticky="w", padx=8)
        self.notify_token_entry = self._ctk_entry(
            frame, self.notify_token_var
        )
        self.notify_token_entry.grid(row=1, column=1, sticky="ew", padx=8, pady=4)
        self.notify_chat_label = ttk.Label(
            frame, text=self._t("notify_chat"), style="Card.TLabel"
        )
        self._bind_text(self.notify_chat_label, "notify_chat")
        self.notify_chat_label.grid(row=2, column=0, sticky="w", padx=8)
        self.notify_chat_entry = self._ctk_entry(
            frame, self.notify_chat_var
        )
        self.notify_chat_entry.grid(row=2, column=1, sticky="ew", padx=8, pady=4)
        self.notify_status = ttk.Label(frame, text="", style="Card.TLabel")
        self.notify_status.grid(row=3, column=0, columnspan=2, sticky="ew", padx=8, pady=(2, 0))
        self.notify_save_button = self._ctk_button(
            frame, "notify_save", command=self.on_save_notify, width=140
        )
        self.notify_save_button.grid(
            row=1, column=2, padx=8, pady=4, sticky="ew"
        )
        self.notify_test_button = self._ctk_button(
            frame, "notify_test", command=self.on_test_notify, width=140
        )
        self.notify_test_button.grid(
            row=2, column=2, padx=8, pady=4, sticky="ew"
        )

    def _build_devices_section(self) -> None:
        header = ttk.Frame(self.tab_search)
        header.pack(fill=tk.X, pady=(10, 0))

        self.devices_title = ttk.Label(header)
        self._bind_text(self.devices_title, "devices_title")
        self.devices_title.pack(side=tk.LEFT)
        self.devices_visible = True
        self.toggle_devices_button = self._ctk_button(
            header, "devices_toggle_collapse", command=self._toggle_devices
        )
        self.toggle_devices_button.pack(side=tk.RIGHT)

        self.devices_collapsed_label = ttk.Label(
            self.tab_search, text=self._t("devices_hidden")
        )

        self.devices_container = ttk.Frame(self.tab_search)
        self.devices_container.pack(fill=tk.BOTH, expand=True, pady=(6, 0))

        toolbar = ttk.Frame(self.devices_container)
        toolbar.pack(fill=tk.X)

        self.export_selected_button = self._ctk_button(
            toolbar, "button_export_selected", command=self.on_export_selected
        )
        self.export_selected_button.pack(
            side=tk.LEFT, padx=6
        )
        self.export_all_button = self._ctk_button(
            toolbar, "button_export_all", command=self.on_export_all
        )
        self.export_all_button.pack(side=tk.LEFT)
        self.devices_live_button = self._ctk_button(
            toolbar,
            "button_device_live",
            command=lambda: self.on_open_device_live(auto_start=True),
        )
        self.devices_live_button.pack(side=tk.LEFT, padx=(6, 0))

        self.selected_count_label = ttk.Label(
            toolbar, text=self._t("label_selected_count_fmt", count=0)
        )
        self.selected_count_label.pack(side=tk.RIGHT)

        tree_frame = ttk.Frame(self.devices_container)
        tree_frame.pack(fill=tk.BOTH, expand=True, pady=(8, 0))

        self.tree = ttk.Treeview(
            tree_frame,
            columns=("idx", "ip", "name", "type", "vendor", "local"),
            show="headings",
            selectmode="extended",
        )
        try:
            self.tree.configure(highlightthickness=0, bd=0, relief="flat")
        except Exception:
            pass
        self.tree.heading("idx")
        self.tree.heading("ip", command=lambda: self._sort_by("ip"))
        self.tree.heading("name", command=lambda: self._sort_by("name"))
        self.tree.heading("type", command=lambda: self._sort_by("type"))
        self.tree.heading("vendor", command=lambda: self._sort_by("vendor"))
        self.tree.heading("local", command=lambda: self._sort_by("local"))
        self._update_sort_headers()
        self.tree.column("idx", width=50, anchor=tk.CENTER)
        self.tree.column("ip", width=120, anchor=tk.W)
        self.tree.column("name", width=240, anchor=tk.W)
        self.tree.column("type", width=160, anchor=tk.W)
        self.tree.column("vendor", width=180, anchor=tk.W)
        self.tree.column("local", width=60, anchor=tk.CENTER)

        yscroll = self._ctk_scrollbar(tree_frame, command=self.tree.yview)
        self.tree.configure(yscrollcommand=yscroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        yscroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(6, 0))

        self.tree.bind("<<TreeviewSelect>>", self.on_select_device)
        self._bind_mousewheel_widget(self.tree)

    def _build_actions_tab(self) -> None:
        label_col_w = 170
        field_wide_w = 320
        field_short_w = 120
        action_btn_w = 170
        padx_label = (12, 8)
        padx_field = (6, 12)
        padx_btn = (10, 12)
        row_pady = 6

        header = ttk.Frame(self.tab_actions)
        header.pack(fill=tk.X)

        self.action_device_label = ttk.Label(header)
        self._bind_text(self.action_device_label, "label_device")
        self.action_device_label.pack(side=tk.LEFT)
        self.action_device_var = tk.StringVar(value="")
        self.action_device_combo_border, self.action_device_combo = self._ctk_optionmenu_border(
            header,
            variable=self.action_device_var,
            values=[],
            command=self.on_action_device_selected,
            width=360,
        )
        self.action_device_combo_border.pack(side=tk.LEFT, padx=6)

        self.selected_label = ttk.Label(self.tab_actions, text=self._t("label_select_device"))
        self.selected_label.pack(anchor=tk.W, pady=(6, 0))

        body = ttk.Frame(self.tab_actions)
        body.pack(fill=tk.BOTH, expand=True, pady=(8, 0))
        body.columnconfigure(0, weight=1)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        left_panel = ttk.Frame(body)
        left_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        right_panel = ttk.Frame(body)
        right_panel.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        right_panel.rowconfigure(1, weight=1)
        right_panel.columnconfigure(0, weight=1)

        canvas = tk.Canvas(left_panel, highlightthickness=0)
        self.action_canvas = canvas
        scrollbar = self._ctk_scrollbar(left_panel, command=canvas.yview)
        self.action_content = ttk.Frame(canvas)

        self.action_content.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all")),
        )
        canvas_window = canvas.create_window((0, 0), window=self.action_content, anchor="nw")

        def _sync_width(event):
            canvas.itemconfigure(canvas_window, width=event.width)

        canvas.bind("<Configure>", _sync_width)
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y, padx=(6, 0))
        self._bind_mousewheel_widget(canvas)
        self._bind_mousewheel_area(left_panel, canvas)

        self.action_content.columnconfigure(0, weight=1)

        health_frame, health_card = self._create_card(
            self.action_content, title_key="health_title", padding=8, radius=12
        )
        health_card.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        health_frame.columnconfigure(0, minsize=label_col_w, weight=0)
        health_frame.columnconfigure(1, weight=1)
        health_frame.columnconfigure(2, minsize=action_btn_w, weight=0)
        self.health_dns_label = ttk.Label(
            health_frame, text=self._t("label_dns"), style="Card.TLabel"
        )
        self._bind_text(self.health_dns_label, "label_dns")
        self.health_dns_label.grid(row=0, column=0, sticky="w", padx=padx_label, pady=row_pady)
        self.health_dns_var = tk.StringVar(value="example.com")
        self.health_dns_entry = self._ctk_entry(health_frame, self.health_dns_var, width=field_wide_w)
        self.health_dns_entry.grid(row=0, column=1, sticky="ew", padx=padx_field, pady=row_pady)
        self.health_ip_label = ttk.Label(
            health_frame, text=self._t("label_internet_ip"), style="Card.TLabel"
        )
        self._bind_text(self.health_ip_label, "label_internet_ip")
        self.health_ip_label.grid(
            row=1, column=0, sticky="w", padx=padx_label, pady=row_pady
        )
        self.health_ip_var = tk.StringVar(value="1.1.1.1")
        self.health_ip_entry = self._ctk_entry(health_frame, self.health_ip_var, width=field_wide_w)
        self.health_ip_entry.grid(row=1, column=1, sticky="ew", padx=padx_field, pady=row_pady)
        self.health_button = self._ctk_button(
            health_frame, "button_check", command=self.on_health_check, width=action_btn_w
        )
        self.health_button.grid(row=0, column=2, rowspan=2, sticky="ew", padx=padx_btn, pady=row_pady)

        ping_frame, ping_card = self._create_card(
            self.action_content, title_key="ping_title", padding=8, radius=12
        )
        ping_card.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        ping_frame.columnconfigure(0, minsize=label_col_w, weight=0)
        ping_frame.columnconfigure(1, weight=1)
        ping_frame.columnconfigure(2, minsize=action_btn_w, weight=0)
        self.ping_button = self._ctk_button(
            ping_frame, "button_check", command=self.on_ping, width=action_btn_w
        )
        self.ping_button.grid(row=0, column=2, sticky="ew", padx=padx_btn, pady=(row_pady, 10))

        iface_frame, iface_card = self._create_card(
            self.action_content, title_key="iface_title", padding=8, radius=12
        )
        iface_card.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        iface_frame.columnconfigure(0, minsize=label_col_w, weight=0)
        iface_frame.columnconfigure(1, weight=1)
        iface_frame.columnconfigure(2, minsize=action_btn_w, weight=0)
        self.iface_label = ttk.Label(
            iface_frame, text=self._t("label_interface"), style="Card.TLabel"
        )
        self._bind_text(self.iface_label, "label_interface")
        self.iface_label.grid(row=0, column=0, sticky="w", padx=padx_label, pady=row_pady)
        self.iface_var = tk.StringVar(value="")
        self.iface_combo_border, self.iface_combo = self._ctk_optionmenu_border(
            iface_frame,
            variable=self.iface_var,
            values=[],
            width=field_wide_w,
        )
        self.iface_combo_border.grid(row=0, column=1, sticky="ew", padx=padx_field, pady=row_pady)
        self.iface_interval_label = ttk.Label(
            iface_frame, text=self._t("label_interval_sec"), style="Card.TLabel"
        )
        self._bind_text(self.iface_interval_label, "label_interval_sec")
        self.iface_interval_label.grid(
            row=1, column=0, sticky="w", padx=padx_label, pady=row_pady
        )
        self.iface_interval_var = tk.StringVar(
            value=str(self.cfg["monitoring"]["iface_interval_sec"])
        )
        self.iface_interval_entry = self._ctk_entry(
            iface_frame, self.iface_interval_var, width=field_short_w
        )
        self.iface_interval_entry.grid(
            row=1, column=1, sticky="w", padx=padx_field, pady=row_pady
        )
        self.iface_packets_label = ttk.Label(
            iface_frame, text=self._t("label_packets"), style="Card.TLabel"
        )
        self._bind_text(self.iface_packets_label, "label_packets")
        self.iface_packets_label.grid(row=2, column=0, sticky="w", padx=padx_label, pady=row_pady)
        self.iface_count_var = tk.StringVar(value="200")
        self.iface_count_entry = self._ctk_entry(
            iface_frame, self.iface_count_var, width=field_short_w
        )
        self.iface_count_entry.grid(
            row=2, column=1, sticky="w", padx=padx_field, pady=row_pady
        )
        self.iface_duration_label = ttk.Label(
            iface_frame, text=self._t("label_duration_sec"), style="Card.TLabel"
        )
        self._bind_text(self.iface_duration_label, "label_duration_sec")
        self.iface_duration_label.grid(
            row=3, column=0, sticky="w", padx=padx_label, pady=row_pady
        )
        self.iface_duration_var = tk.StringVar(value="5")
        self.iface_duration_entry = self._ctk_entry(
            iface_frame, self.iface_duration_var, width=field_short_w
        )
        self.iface_duration_entry.grid(
            row=3, column=1, sticky="w", padx=padx_field, pady=row_pady
        )
        self.iface_speed_button = self._ctk_button(
            iface_frame, "button_speed", command=self.on_iface_rate, width=action_btn_w
        )
        self.iface_speed_button.grid(
            row=0, column=2, rowspan=2, sticky="ew", padx=padx_btn, pady=row_pady
        )
        self.iface_slice_button = self._ctk_button(
            iface_frame, "button_slice", command=self.on_iface_slice, width=action_btn_w
        )
        self.iface_slice_button.grid(
            row=2, column=2, rowspan=2, sticky="ew", padx=padx_btn, pady=row_pady
        )

        pcap_frame, pcap_card = self._create_card(
            self.action_content, title_key="pcap_title", padding=8, radius=12
        )
        pcap_card.grid(row=3, column=0, sticky="ew", pady=(0, 8))
        pcap_frame.columnconfigure(0, minsize=label_col_w, weight=0)
        pcap_frame.columnconfigure(1, weight=1)
        pcap_frame.columnconfigure(2, minsize=action_btn_w, weight=0)
        self.pcap_iface_label = ttk.Label(
            pcap_frame, text=self._t("label_interface"), style="Card.TLabel"
        )
        self._bind_text(self.pcap_iface_label, "label_interface")
        self.pcap_iface_label.grid(row=0, column=0, sticky="w", padx=padx_label, pady=row_pady)
        self.pcap_iface_var = tk.StringVar(value="")
        self.pcap_iface_combo_border, self.pcap_iface_combo = self._ctk_optionmenu_border(
            pcap_frame,
            variable=self.pcap_iface_var,
            values=[],
            command=self._on_pcap_interface_changed,
            width=field_wide_w,
        )
        self.pcap_iface_combo_border.grid(row=0, column=1, sticky="ew", padx=padx_field, pady=row_pady)
        self.pcap_packets_label = ttk.Label(
            pcap_frame, text=self._t("label_packets"), style="Card.TLabel"
        )
        self._bind_text(self.pcap_packets_label, "label_packets")
        self.pcap_packets_label.grid(row=1, column=0, sticky="w", padx=padx_label, pady=row_pady)
        self.pcap_count_var = tk.StringVar(value="20")
        self.pcap_count_entry = self._ctk_entry(
            pcap_frame, self.pcap_count_var, width=field_short_w
        )
        self.pcap_count_entry.grid(
            row=1, column=1, sticky="w", padx=padx_field, pady=row_pady
        )
        self.pcap_duration_label = ttk.Label(
            pcap_frame, text=self._t("label_duration_sec"), style="Card.TLabel"
        )
        self._bind_text(self.pcap_duration_label, "label_duration_sec")
        self.pcap_duration_label.grid(
            row=2, column=0, sticky="w", padx=padx_label, pady=row_pady
        )
        self.pcap_duration_var = tk.StringVar(value="5")
        self.pcap_duration_entry = self._ctk_entry(
            pcap_frame, self.pcap_duration_var, width=field_short_w
        )
        self.pcap_duration_entry.grid(
            row=2, column=1, sticky="w", padx=padx_field, pady=row_pady
        )
        self.pcap_button = self._ctk_button(
            pcap_frame, "button_pcap", command=self.on_pcap, width=action_btn_w
        )
        self.pcap_button.grid(
            row=0, column=2, rowspan=3, sticky="ew", padx=padx_btn, pady=row_pady
        )
        self.pcap_status_label = ttk.Label(
            pcap_frame,
            text="",
            style="Card.TLabel",
        )
        self.pcap_status_label.grid(
            row=3,
            column=0,
            columnspan=3,
            sticky="w",
            padx=padx_label,
            pady=(2, 0),
        )
        self.pcap_note_label = ttk.Label(
            pcap_frame, text=self._t("pcap_note"), style="Card.TLabel"
        )
        self._bind_text(self.pcap_note_label, "pcap_note")
        self.pcap_note_label.grid(
            row=4,
            column=0,
            columnspan=3,
            sticky="w",
            padx=padx_label,
            pady=(2, 8),
        )

        progress_frame = ttk.Frame(right_panel)
        progress_frame.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        progress_frame.columnconfigure(0, weight=1)
        self.action_progress_frame = progress_frame
        self.action_progress = ttk.Progressbar(progress_frame, mode="indeterminate")
        self.action_progress.grid(row=0, column=0, sticky="ew")
        self.action_progress.grid_remove()
        self.action_status_label = ttk.Label(progress_frame, text="")
        self.action_status_label.grid(row=1, column=0, sticky="w", pady=(4, 0))
        self.action_progress_frame.grid_remove()

        log_frame, log_card = self._create_card(
            right_panel, title_key="results_title", padding=8, radius=12, auto_height=False
        )
        log_card.grid(row=1, column=0, sticky="nsew")
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)
        self.action_log = tk.Text(
            log_frame,
            height=14,
            wrap=tk.WORD,
            relief="flat",
            bd=0,
            highlightthickness=0,
        )
        self.action_log.grid(row=0, column=0, sticky="nsew", padx=(6, 2), pady=6)
        action_yscroll = self._ctk_scrollbar(log_frame, command=self.action_log.yview)
        self.action_log.configure(yscrollcommand=action_yscroll.set)
        action_yscroll.grid(row=0, column=1, sticky="ns", padx=(2, 6), pady=6)
        self._bind_mousewheel_widget(self.action_log)

        self.action_buttons = [
            self.health_button,
            self.ping_button,
            self.iface_speed_button,
            self.iface_slice_button,
            self.pcap_button,
        ]
        self.action_inputs = [
            self.action_device_combo,
            self.iface_combo,
            self.pcap_iface_combo,
            self.iface_interval_entry,
            self.iface_count_entry,
            self.iface_duration_entry,
            self.pcap_count_entry,
            self.pcap_duration_entry,
            self.health_dns_entry,
            self.health_ip_entry,
        ]

    def _build_logs_tab(self) -> None:
        log_frame, log_card = self._create_card(
            self.tab_logs, padding=8, radius=12, auto_height=False
        )
        log_card.pack(fill=tk.BOTH, expand=True)
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)
        self.log = tk.Text(
            log_frame,
            height=16,
            wrap=tk.WORD,
            relief="flat",
            bd=0,
            highlightthickness=0,
        )
        self.log.grid(row=0, column=0, sticky="nsew", padx=(10, 4), pady=10)
        log_yscroll = self._ctk_scrollbar(log_frame, command=self.log.yview)
        self.log.configure(yscrollcommand=log_yscroll.set)
        log_yscroll.grid(row=0, column=1, sticky="ns", padx=(4, 10), pady=10)
        self._bind_mousewheel_widget(self.log)

    def _cleanup_tr_widgets(self) -> None:
        self._tr_widgets = [
            (widget, key, prop)
            for widget, key, prop in self._tr_widgets
            if widget.winfo_exists()
        ]

    def _rebuild_help_tab(self) -> None:
        for child in self.tab_help.winfo_children():
            child.destroy()
        self._build_help_tab()
        self._cleanup_tr_widgets()
        self._apply_theme()

    def _on_profile_changed(self, _event=None) -> None:
        self.profile_code = self._profile_code_from_label(self.mode_var.get())
        self._save_app_settings(show_status=False)

    def _on_language_changed(self, _event=None) -> None:
        self.lang = self._lang_code_from_label(self.lang_var.get())
        self._save_app_settings(show_status=False)
        self._apply_language()
        self._rebuild_help_tab()

    def _on_theme_changed(self, _event=None) -> None:
        self.theme_name = self._theme_code_from_label(self.theme_var.get())
        self._save_app_settings(show_status=False)
        self._apply_theme()

    def _on_scale_changed(self, _event=None) -> None:
        value = self.scale_var.get().strip().replace("%", "")
        try:
            scale = int(value)
        except Exception:
            scale = 100
        self.scale_percent = min(200, max(50, scale))
        self.scale_var.set(self._scale_label(self.scale_percent))
        self._apply_scale()
        self._save_app_settings(show_status=False)

    def _on_speed_unit_changed(self, _event=None) -> None:
        self.traffic_speed_unit = self._speed_unit_code_from_label(
            self.speed_unit_var.get()
        )
        self._save_app_settings(show_status=False)

    def _sync_admin_settings_button(self) -> None:
        if not hasattr(self, "admin_action_button"):
            return
        self.admin_action_button.grid()
        self._update_admin_button_state()

    def _on_admin_toggle(self) -> None:
        self._sync_admin_settings_button()

    def _scheduler_enabled(self) -> bool:
        if hasattr(self, "scheduler_enabled_var"):
            return bool(self.scheduler_enabled_var.get())
        scheduler = self.app_settings.get("scheduler", {})
        return bool(scheduler.get("enabled", False))

    def _scheduler_interval_min(self) -> int:
        if hasattr(self, "scheduler_interval_var"):
            raw = str(self.scheduler_interval_var.get()).strip()
        else:
            raw = str(self.app_settings.get("scheduler", {}).get("interval_min", 15))
        try:
            value = int(raw)
        except Exception:
            value = 15
        value = max(1, min(1440, value))
        if hasattr(self, "scheduler_interval_var"):
            self.scheduler_interval_var.set(str(value))
        return value

    def _update_scheduler_status_label(self) -> None:
        if not hasattr(self, "scheduler_status_label"):
            return
        colors = self._theme_palette()
        if not self._scheduler_enabled():
            self.scheduler_status_label.configure(
                text=self._t("scheduler_status_off"),
                foreground=colors["muted"],
            )
            return
        interval = self._scheduler_interval_min()
        self.scheduler_status_label.configure(
            text=self._t("scheduler_status_wait_fmt", interval=interval),
            foreground=colors["text"],
        )

    def _cancel_scan_scheduler(self) -> None:
        if self.scheduled_scan_id is None:
            return
        try:
            self.root.after_cancel(self.scheduled_scan_id)
        except Exception:
            pass
        self.scheduled_scan_id = None

    def _restart_scan_scheduler(self) -> None:
        self._cancel_scan_scheduler()
        if not self._scheduler_enabled():
            self._update_scheduler_status_label()
            return
        interval_ms = self._scheduler_interval_min() * 60 * 1000
        self.scheduled_scan_id = self.root.after(interval_ms, self._on_scheduled_scan_tick)
        self._update_scheduler_status_label()

    def _on_scheduled_scan_tick(self) -> None:
        self.scheduled_scan_id = None
        if not self._scheduler_enabled():
            return
        if self.scan_in_progress or self.action_busy:
            self._log(self._t("log_scheduler_skip_busy"), level="DEBUG", scope="SCHED")
            self._restart_scan_scheduler()
            return
        self._log(self._t("log_scheduler_run"), scope="SCHED")
        started = self.on_scan(scheduled=True)
        if not started:
            self._restart_scan_scheduler()

    def on_apply_scheduler(self) -> None:
        self._scheduler_interval_min()
        self._save_app_settings(show_status=False)
        self._restart_scan_scheduler()
        if hasattr(self, "notify_status"):
            self.notify_status.configure(text=self._t("msg_scheduler_applied"))

    def on_scheduler_scan_now(self) -> None:
        self.on_scan(scheduled=True)

    def _on_scheduler_toggle(self) -> None:
        self._save_app_settings(show_status=False)
        self._restart_scan_scheduler()

    def _on_alerts_enabled_changed(self) -> None:
        self._apply_alert_rules_enabled_state()
        self._save_app_settings(show_status=False)

    def _on_alert_rule_changed(self) -> None:
        self._save_app_settings(show_status=False)

    def _apply_alert_rules_enabled_state(self) -> None:
        enabled = bool(self.alerts_enabled_var.get()) if hasattr(self, "alerts_enabled_var") else True
        for widget in getattr(self, "alert_rule_widgets", []):
            try:
                widget.configure(state="normal" if enabled else "disabled")
            except Exception:
                pass

    def _text_widget_value(self, name: str) -> str:
        widget = getattr(self, name, None)
        if widget is None:
            return ""
        try:
            return str(widget.get("1.0", "end-1c")).strip()
        except Exception:
            return ""

    def _access_lists(self) -> tuple[list[str], list[str]]:
        if hasattr(self, "whitelist_text") and hasattr(self, "blacklist_text"):
            whitelist = parse_list_text(self._text_widget_value("whitelist_text"))
            blacklist = parse_list_text(self._text_widget_value("blacklist_text"))
            return whitelist, blacklist
        lists_cfg = self.app_settings.get("access_lists", {})
        whitelist_raw = lists_cfg.get("whitelist") or []
        blacklist_raw = lists_cfg.get("blacklist") or []
        if isinstance(whitelist_raw, str):
            whitelist = parse_list_text(whitelist_raw)
        else:
            whitelist = [str(item) for item in whitelist_raw]
        if isinstance(blacklist_raw, str):
            blacklist = parse_list_text(blacklist_raw)
        else:
            blacklist = [str(item) for item in blacklist_raw]
        return whitelist, blacklist

    def _alert_rules(self) -> dict:
        if hasattr(self, "alert_rule_vars"):
            return {
                "enabled": bool(self.alerts_enabled_var.get()),
                "new": bool(self.alert_rule_vars["new"].get()),
                "removed": bool(self.alert_rule_vars["removed"].get()),
                "mac_change": bool(self.alert_rule_vars["mac_change"].get()),
                "ports_change": bool(self.alert_rule_vars["ports_change"].get()),
                "type_change": bool(self.alert_rule_vars["type_change"].get()),
                "risk_ports": bool(self.alert_rule_vars["risk_ports"].get()),
                "unknown_device": bool(self.alert_rule_vars["unknown_device"].get()),
                "blacklist": bool(self.alert_rule_vars["blacklist"].get()),
            }
        return dict(self.app_settings.get("alerts", {}))

    def _notify_config(self) -> dict:
        if not hasattr(self, "notify_local_var"):
            return dict(self.app_settings.get("notify", {}))
        return {
            "local_enabled": bool(self.notify_local_var.get()),
            "telegram_enabled": bool(self.notify_telegram_var.get()),
            "telegram_token": self.notify_token_var.get().strip(),
            "telegram_chat_id": self.notify_chat_var.get().strip(),
        }

    def _report_directory(self) -> str:
        if hasattr(self, "reports_dir_var"):
            raw = self.reports_dir_var.get().strip()
        else:
            raw = str(self.app_settings.get("reports", {}).get("dir", "")).strip()
        if not raw:
            raw = default_reports_dir()
            if hasattr(self, "reports_dir_var"):
                self.reports_dir_var.set(raw)
        expanded = os.path.abspath(os.path.expanduser(raw))
        return expanded

    def _device_list_prefix(
        self,
        device: Device,
        whitelist: Optional[list[str]] = None,
        blacklist: Optional[list[str]] = None,
    ) -> str:
        if whitelist is None or blacklist is None:
            whitelist, blacklist = self._access_lists()
        if blacklist and device_matches_any(device, blacklist):
            return "[BL] "
        if whitelist and device_matches_any(device, whitelist):
            return "[WL] "
        return ""

    def _run_alert_rules(self, changes: dict) -> list[str]:
        rules = self._alert_rules()
        if not rules.get("enabled", True):
            return []
        whitelist, blacklist = self._access_lists()
        alerts = evaluate_alerts(
            devices=self.state.devices,
            changes=changes or {},
            rules=rules,
            whitelist=whitelist,
            blacklist=blacklist,
            lang=self.lang,
        )
        if not alerts:
            self.last_alert_messages = set()
            self._log(self._t("log_alerts_none"), level="DEBUG", scope="ALERT")
            return []
        fresh_alerts = [line for line in alerts if line not in self.last_alert_messages]
        self.last_alert_messages = set(alerts)
        self._log(self._t("log_alerts_header"), scope="ALERT")
        for line in fresh_alerts or alerts:
            self._log(line, level="WARN", scope="ALERT")
        if not fresh_alerts:
            return alerts
        notify_cfg = self._notify_config()
        if not notify_cfg.get("local_enabled") and not notify_cfg.get("telegram_enabled"):
            return alerts
        message_lines = list(fresh_alerts[:12])
        if len(fresh_alerts) > 12:
            message_lines.append(
                self._l(f"... +{len(fresh_alerts) - 12}", f"... +{len(fresh_alerts) - 12}")
            )
        errors = send_message_notification(
            notify_cfg,
            title=self._l("NetScope: алерты сети", "NetScope: network alerts"),
            message="\n".join(message_lines),
            lang=self.lang,
        )
        if errors:
            for err in errors:
                self._log(
                    self._t("log_alerts_send_error_fmt", error=err),
                    level="ERROR",
                    scope="ALERT",
                )
        else:
            self._log(
                self._t("log_alerts_sent_fmt", count=len(fresh_alerts)),
                level="SUCCESS",
                scope="ALERT",
            )
        return alerts

    def _generate_report_async(
        self,
        reason: str = "manual",
        changes: Optional[dict] = None,
        alerts: Optional[list[str]] = None,
    ) -> None:
        if not self.state.devices:
            if reason == "manual":
                messagebox.showinfo(self._t("msg_no_data_title"), self._t("msg_report_no_devices"))
            return
        changes_payload = dict(changes or self.last_changes or {})
        if alerts is None:
            rules = self._alert_rules()
            whitelist, blacklist = self._access_lists()
            alerts_payload = evaluate_alerts(
                devices=self.state.devices,
                changes=changes_payload,
                rules=rules,
                whitelist=whitelist,
                blacklist=blacklist,
                lang=self.lang,
            )
        else:
            alerts_payload = list(alerts or [])
        reports_dir = self._report_directory()
        cidr = self.cidr_var.get().strip() or "auto"
        profile = self.mode_var.get().strip() if hasattr(self, "mode_var") else self.profile_code

        def run():
            return generate_report(
                devices=self.state.devices,
                changes=changes_payload,
                alerts=alerts_payload,
                cidr=cidr,
                profile=profile,
                reason=reason,
                reports_dir=reports_dir,
                lang=self.lang,
            )

        def done(result, error):
            if error:
                self._log(
                    self._t("msg_report_failed_fmt", error=error),
                    level="ERROR",
                    scope="REPORT",
                )
                if reason == "manual":
                    messagebox.showerror(
                        self._t("msg_error_title"),
                        self._t("msg_report_failed_fmt", error=error),
                    )
                return
            txt_path = result.get("txt") if isinstance(result, dict) else ""
            json_path = result.get("json") if isinstance(result, dict) else ""
            display = txt_path or json_path or reports_dir
            self._log(
                self._t("msg_report_done_fmt", path=display),
                level="SUCCESS",
                scope="REPORT",
            )
            if reason == "manual":
                messagebox.showinfo(
                    self._t("msg_export_title"),
                    self._t("msg_report_done_fmt", path=display),
                )

        self._run_async(run, done)

    def on_generate_report(self) -> None:
        self._save_app_settings(show_status=False)
        self._generate_report_async(reason="manual")

    def on_open_reports_dir(self) -> None:
        path = self._report_directory()
        os.makedirs(path, exist_ok=True)
        self._open_file(path)

    def _is_universal_iface(self, value: str) -> bool:
        current = (value or "").strip().lower()
        if not current:
            return False
        labels = {
            self._t("iface_universal").strip().lower(),
            "универсальный (авто)",
            "universal (auto)",
        }
        return current in labels

    def _interface_is_up(self, interface: str) -> Optional[bool]:
        name = (interface or "").strip()
        if not name:
            return None
        if self._is_universal_iface(name):
            return None
        stats = psutil.net_if_stats().get(name)
        if stats is None:
            return None
        return bool(stats.isup)

    def _on_pcap_interface_changed(self, _value=None) -> None:
        self._update_pcap_status_line()

    def _update_pcap_status_line(self) -> None:
        if not hasattr(self, "pcap_status_label"):
            return
        colors = self._theme_palette()
        iface = self.pcap_iface_var.get().strip() if hasattr(self, "pcap_iface_var") else ""
        rights = (
            self._t("pcap_status_rights_yes")
            if self._is_admin()
            else self._t("pcap_status_rights_no")
        )
        iface_up = self._interface_is_up(iface)
        if self._is_universal_iface(iface):
            iface_text = self._t("pcap_status_iface_auto")
            iface_up = None
        elif iface:
            if iface_up is True:
                state = self._t("pcap_status_iface_up")
            elif iface_up is False:
                state = self._t("pcap_status_iface_down")
            else:
                state = self._t("pcap_status_iface_unknown")
            iface_text = f"{iface} ({state})"
        else:
            iface_text = self._t("pcap_status_iface_none")
        warn = (not self._is_admin()) or (iface_up is False)
        self.pcap_status_label.configure(
            text=self._t("pcap_status_fmt", rights=rights, iface=iface_text),
            foreground=colors["warn"] if warn else colors["text"],
        )

    def _interfaces(self) -> List[str]:
        names: List[str] = []
        for name, stats in psutil.net_if_stats().items():
            if not stats.isup:
                continue
            if name.lower().startswith("lo"):
                continue
            names.append(name)
        return names

    def _refresh_interfaces(self) -> None:
        interfaces = self._interfaces()
        if not interfaces:
            interfaces = [""]
        pcap_values = [self._t("iface_universal")] + [name for name in interfaces if name]
        self.iface_combo.configure(values=interfaces)
        self.pcap_iface_combo.configure(values=pcap_values)
        if not self.iface_var.get() or self.iface_var.get() not in interfaces:
            self.iface_var.set(interfaces[0])
        current_pcap = self.pcap_iface_var.get().strip() if hasattr(self, "pcap_iface_var") else ""
        if not current_pcap or (current_pcap not in pcap_values and not self._is_universal_iface(current_pcap)):
            self.pcap_iface_var.set(self._t("iface_universal"))
        self._update_pcap_status_line()

    def _toggle_devices(self) -> None:
        if self.devices_visible:
            self.devices_container.pack_forget()
            self.devices_collapsed_label.pack(anchor=tk.W, pady=(6, 0))
            self.devices_visible = False
        else:
            self.devices_collapsed_label.pack_forget()
            self.devices_container.pack(fill=tk.BOTH, expand=True, pady=(6, 0))
            self.devices_visible = True
        self._update_toggle_devices_text()

    def _populate_action_devices(self, devices: List[Device]) -> None:
        ordered = sort_devices_local_first(devices)
        self.action_device_values: dict[str, str] = {}
        values: List[str] = []
        for dev in ordered:
            name = dev.device_name or dev.hostname or dev.ip
            display = f"{name} ({dev.ip})"
            values.append(display)
            self.action_device_values[display] = dev.ip
        self.action_device_combo.configure(values=values or [""])
        current = self.action_device_var.get()
        if current in self.action_device_values:
            return
        if values:
            self.action_device_var.set(values[0])
            self._update_selected_label_by_ip(self.action_device_values[values[0]])
        else:
            self.action_device_var.set("")
            self.selected_label.configure(text=self._t("label_select_device"))

    def _update_selected_label_by_ip(self, ip: str) -> None:
        for dev in self.state.devices:
            if dev.ip == ip:
                name = dev.device_name or dev.hostname or dev.ip
                dtype = dev.device_type or "-"
                local = self._t("label_local_suffix") if dev.is_local else ""
                self.selected_label.configure(text=f"{name} — {dtype}{local}")
                return

    def _update_history(self) -> dict:
        current = snapshot_devices(self.state.devices)
        previous = load_history(self.history_path)
        changes = diff_history(previous, current)
        save_history(current, self.history_path)
        save_last_changes(changes, self.history_changes_path)
        self.last_changes = changes
        self._log_history_changes(changes)
        return changes

    def _log_history_changes(self, changes: dict) -> None:
        if not any(changes.values()):
            self._log(self._t("log_history_none"), scope="HISTORY")
            return
        self._log(self._t("log_history_header"), scope="HISTORY")
        for ip in changes.get("new", []):
            self._log(self._t("log_history_new_fmt", ip=ip), level="SUCCESS", scope="HISTORY")
        for ip in changes.get("removed", []):
            self._log(self._t("log_history_removed_fmt", ip=ip), level="WARN", scope="HISTORY")
        for ip, old, new in changes.get("mac_changed", []):
            self._log(self._t("log_history_mac_fmt", ip=ip, old=old, new=new), scope="HISTORY")
        for ip, added, removed in changes.get("ports_changed", []):
            if added:
                ports = ", ".join(map(str, added))
                self._log(
                    self._t("log_history_ports_added_fmt", ip=ip, ports=ports),
                    scope="HISTORY",
                )
            if removed:
                ports = ", ".join(map(str, removed))
                self._log(
                    self._t("log_history_ports_removed_fmt", ip=ip, ports=ports),
                    level="WARN",
                    scope="HISTORY",
                )
        for ip, old, new in changes.get("type_changed", []):
            self._log(self._t("log_history_type_fmt", ip=ip, old=old, new=new), scope="HISTORY")

    def _notify_changes_async(self, changes: dict) -> None:
        if not any(changes.values()):
            return
        config = self._notify_config()

        def run():
            return notify_changes(config, changes, lang=self.lang)

        def done(result, error):
            if error:
                self._log(
                    self._t("log_notify_error_fmt", error=error),
                    level="ERROR",
                    scope="NOTIFY",
                )
                return
            if result:
                self._log(
                    self._t("log_notify_fmt", details="; ".join(result)),
                    level="SUCCESS",
                    scope="NOTIFY",
                )

        self._run_async(run, done)

    def on_save_notify(self) -> None:
        self._save_app_settings(show_status=True)

    def on_test_notify(self) -> None:
        config = self._notify_config()

        def run():
            return send_test_notification(config, lang=self.lang)

        def done(result, error):
            if error:
                self.notify_status.configure(text=self._t("notify_error_fmt", error=error))
                return
            if result:
                self.notify_status.configure(text="; ".join(result))
            else:
                self.notify_status.configure(text=self._t("notify_test_sent"))

        self._run_async(run, done)

    def _collect_settings(self) -> dict:
        profile = self.profile_code
        whitelist, blacklist = self._access_lists()
        reports_dir = self._report_directory()
        return {
            "cidr": self.cidr_var.get().strip(),
            "profile": profile,
            "language": self.lang,
            "theme": self.theme_name,
            "scale": self.scale_percent,
            "traffic_speed_unit": self._normalize_speed_unit(self.traffic_speed_unit),
            "show_admin_button": self._admin_button_enabled(),
            "notify": self._notify_config(),
            "scheduler": {
                "enabled": self._scheduler_enabled(),
                "interval_min": self._scheduler_interval_min(),
            },
            "alerts": self._alert_rules(),
            "access_lists": {
                "whitelist": whitelist,
                "blacklist": blacklist,
            },
            "reports": {
                "auto_after_scan": bool(
                    self.reports_auto_var.get() if hasattr(self, "reports_auto_var") else False
                ),
                "dir": reports_dir,
            },
        }

    def _save_app_settings(self, show_status: bool = False) -> None:
        settings = self._collect_settings()
        save_settings(settings, self.settings_path)
        self.app_settings = settings
        self._apply_alert_rules_enabled_state()
        self._update_scheduler_status_label()
        if show_status and hasattr(self, "notify_status"):
            self.notify_status.configure(text=self._t("notify_saved"))

    def _log_level_tag(self, level: str) -> str:
        tag = str(level or "INFO").upper()
        if tag == "SUCCESS":
            return "log_success"
        if tag == "WARN":
            return "log_warn"
        if tag == "ERROR":
            return "log_error"
        if tag == "DEBUG":
            return "log_debug"
        return "log_info"

    def _insert_log_line(self, widget: tk.Text, text: str, tag: str) -> None:
        if not widget.winfo_exists():
            return
        start = widget.index("end-1c")
        widget.insert("end-1c", text + "\n")
        end = widget.index("end-1c")
        widget.tag_add(tag, start, end)
        widget.see(tk.END)

    def _write_log_entry(
        self,
        widget: tk.Text,
        text: str,
        level: str = "INFO",
        scope: str = "APP",
    ) -> None:
        level_name = str(level or "INFO").upper()
        scope_name = str(scope or "APP").upper()
        prefix = f"[{datetime.now().strftime('%H:%M:%S')}] [{level_name}] [{scope_name}] "
        lines = str(text or "").splitlines() or [""]
        tag = self._log_level_tag(level_name)
        self._insert_log_line(widget, prefix + lines[0], tag)
        indent = " " * len(prefix)
        for line in lines[1:]:
            self._insert_log_line(widget, indent + line, tag)

    def _configure_log_tags(self, widget: tk.Text) -> None:
        colors = self._theme_palette()
        widget.tag_configure("log_info", foreground=colors["text"])
        widget.tag_configure("log_success", foreground=colors["accent"])
        widget.tag_configure("log_warn", foreground=colors["warn"])
        widget.tag_configure("log_error", foreground=colors["warn"])
        widget.tag_configure("log_debug", foreground=colors["muted"])

    def _log(
        self,
        text: str,
        level: str = "INFO",
        scope: str = "APP",
    ) -> None:
        self._write_log_entry(self.log, text, level=level, scope=scope)

    def _action_log(
        self,
        text: str,
        level: str = "INFO",
        scope: str = "ACTION",
        mirror_main: bool = True,
    ) -> None:
        self._write_log_entry(self.action_log, text, level=level, scope=scope)
        if mirror_main:
            self._write_log_entry(self.log, text, level=level, scope=scope)

    def _log_block(
        self,
        title: str,
        lines: List[str],
        level: str = "INFO",
        scope: str = "APP",
        to_action: bool = False,
    ) -> None:
        payload = [title]
        for line in lines:
            line_text = str(line or "").strip()
            if line_text:
                payload.append(f"- {line_text}")
        text = "\n".join(payload)
        if to_action:
            self._action_log(text, level=level, scope=scope)
        else:
            self._log(text, level=level, scope=scope)

    def _format_top_counter(self, counter: Counter, limit: int = 5) -> str:
        parts: List[str] = []
        for name, count in counter.most_common(limit):
            parts.append(f"{name}: {count}")
        return ", ".join(parts)

    def _device_summary_lines(self, devices: List[Device]) -> List[str]:
        total = len(devices)
        local = sum(1 for d in devices if d.is_local)
        gateways = sum(1 for d in devices if d.is_gateway)
        with_name = sum(1 for d in devices if (d.device_name or d.hostname))
        with_mac = sum(1 for d in devices if d.mac)
        with_vendor = sum(1 for d in devices if d.vendor)
        with_type = sum(1 for d in devices if d.device_type)
        with_ports = sum(1 for d in devices if d.open_ports)
        with_risk = sum(1 for d in devices if d.risk_flags)
        type_counter = Counter(d.device_type or self._l("не определён", "unknown") for d in devices)
        vendor_counter = Counter(d.vendor or self._l("не определён", "unknown") for d in devices)
        lines = [
            self._l(f"Всего: {total}", f"Total: {total}"),
            self._l(f"Локальных: {local}", f"Local: {local}"),
            self._l(f"Шлюзов: {gateways}", f"Gateways: {gateways}"),
            self._l(f"С именем: {with_name}", f"With name: {with_name}"),
            self._l(f"С MAC: {with_mac}", f"With MAC: {with_mac}"),
            self._l(f"С типом: {with_type}", f"With type: {with_type}"),
            self._l(f"С вендором: {with_vendor}", f"With vendor: {with_vendor}"),
            self._l(f"С открытыми портами: {with_ports}", f"With open ports: {with_ports}"),
            self._l(f"С рисками: {with_risk}", f"With risks: {with_risk}"),
        ]
        if type_counter:
            lines.append(
                self._l(
                    f"Топ типов: {self._format_top_counter(type_counter)}",
                    f"Top types: {self._format_top_counter(type_counter)}",
                )
            )
        if vendor_counter:
            lines.append(
                self._l(
                    f"Топ вендоров: {self._format_top_counter(vendor_counter)}",
                    f"Top vendors: {self._format_top_counter(vendor_counter)}",
                )
            )
        return lines

    def _device_line(self, dev: Device) -> str:
        name = dev.device_name or dev.hostname or "-"
        dtype = dev.device_type or self._l("не определён", "unknown")
        vendor = dev.vendor or self._l("не определён", "unknown")
        mac = dev.mac or "-"
        ports = ",".join(str(p.port) for p in dev.open_ports) or "-"
        risks = ",".join(str(r.port) for r in dev.risk_flags) or "-"
        local = self._l("да", "yes") if dev.is_local else "-"
        return (
            f"{dev.ip} | {name} | {dtype} | {vendor} | MAC {mac} | "
            f"{self._l('порты', 'ports')}: {ports} | {self._l('риски', 'risks')}: {risks} | "
            f"{self._l('лок.', 'local')}: {local}"
        )

    def _log_device_summary(self, devices: List[Device], scope: str = "DISCOVERY") -> None:
        if not devices:
            self._log(
                self._l("Устройства не найдены", "No devices found"),
                level="WARN",
                scope=scope,
            )
            return
        self._log_block(
            self._l("Сводка по устройствам", "Device summary"),
            self._device_summary_lines(devices),
            level="INFO",
            scope=scope,
        )
        device_lines = [self._device_line(dev) for dev in devices]
        self._log_block(
            self._l("Список устройств", "Device list"),
            device_lines,
            level="DEBUG",
            scope=scope,
        )

    def _start_analysis_progress(self) -> None:
        self.analysis_progress.grid()
        self.analysis_progress.start(10)
        self._set_search_status("status_auto")

    def _stop_analysis_progress(self, status_key: str) -> None:
        self.analysis_progress.stop()
        self.analysis_progress.grid_remove()
        self._set_search_status(status_key)

    def _clear_action_log(self) -> None:
        self.action_log.delete("1.0", tk.END)

    def _set_action_busy(self, busy: bool, status: str = "") -> None:
        self.action_busy = busy
        state = "disabled" if busy else "normal"
        for btn in getattr(self, "action_buttons", []):
            try:
                btn.configure(state=state)
            except Exception:
                pass
        for widget in getattr(self, "action_inputs", []):
            if isinstance(widget, (ctk.CTkOptionMenu, ctk.CTkComboBox)):
                if busy:
                    widget.configure(state="disabled")
                else:
                    if bool(getattr(widget, "_netscope_readonly", False)):
                        self._ctk_safe_configure(widget, state="readonly")
                    else:
                        widget.configure(state="normal")
            else:
                widget.configure(state="disabled" if busy else "normal")
        if busy:
            if hasattr(self, "action_progress_frame"):
                self.action_progress_frame.grid()
            self.action_progress.grid()
            self.action_progress.start(10)
            self.action_status_label.configure(text=status)
        else:
            self.action_progress.stop()
            self.action_progress.grid_remove()
            self.action_status_label.configure(text="")
            if hasattr(self, "action_progress_frame"):
                self.action_progress_frame.grid_remove()

    def _run_async(self, func, on_done):
        def task():
            try:
                result = func()
                self.root.after(0, lambda: on_done(result, None))
            except Exception as exc:  # pragma: no cover - UI error path
                self.root.after(0, lambda: on_done(None, exc))

        threading.Thread(target=task, daemon=True).start()

    def _on_app_close(self) -> None:
        self._close_all_live_views()
        self._stop_live_monitor()
        self._stop_background_live_monitor()
        try:
            self.root.destroy()
        except Exception:
            pass

    def _probe_ping_once(self, ip: str, timeout_sec: float) -> tuple[Optional[float], float]:
        try:
            result = run_target_monitor(ip, 1, timeout_sec)
            return result.avg_latency_ms, float(result.packet_loss)
        except Exception:
            return None, 100.0

    def _background_monitor_iface(self) -> str:
        iface = self.iface_var.get().strip() if hasattr(self, "iface_var") else ""
        if iface and not self._is_universal_iface(iface):
            return iface
        return self._pick_busiest_interface()

    def _pick_busiest_interface(self) -> str:
        interfaces = self._interfaces()
        if not interfaces:
            return ""
        now = time.time()
        counters = psutil.net_io_counters(pernic=True)
        best_iface = interfaces[0]
        best_rate = -1.0
        for iface in interfaces:
            io = counters.get(iface)
            if io is None:
                continue
            total = int(io.bytes_sent) + int(io.bytes_recv)
            prev_total, prev_ts = self.bg_iface_prev_totals.get(iface, (total, now))
            dt = max(0.001, now - float(prev_ts))
            delta = total - int(prev_total)
            rate = float(delta) / dt if delta > 0 else 0.0
            self.bg_iface_prev_totals[iface] = (total, now)
            if rate > best_rate:
                best_rate = rate
                best_iface = iface
        return best_iface

    def _start_background_live_monitor(self) -> None:
        thread = self.bg_live_thread
        if thread and thread.is_alive():
            return
        self.bg_live_stop.clear()
        self.bg_live_thread = threading.Thread(
            target=self._background_live_loop,
            daemon=True,
        )
        self.bg_live_thread.start()

    def _stop_background_live_monitor(self) -> None:
        self.bg_live_stop.set()
        thread = self.bg_live_thread
        if thread and thread.is_alive():
            try:
                thread.join(timeout=1.5)
            except Exception:
                pass
        self.bg_live_thread = None

    def _read_live_stat(self, ip: str) -> Optional[dict]:
        with self.bg_live_lock:
            data = self.device_live_stats.get(ip)
            if not data:
                return None
            cloned = dict(data)
            for key in ("history_ping", "history_traffic", "history_ts"):
                value = data.get(key)
                if isinstance(value, list):
                    cloned[key] = list(value)
            return cloned

    def _extract_talkers(self, summary) -> Dict[str, tuple[int, int]]:
        result: Dict[str, tuple[int, int]] = {}
        for ip, byte_count, packet_count in summary.top_talkers:
            result[str(ip)] = (int(byte_count), int(packet_count))
        return result

    def _pcap_permission_error(self, error_text: str) -> bool:
        low = str(error_text or "").lower()
        markers = (
            "permission denied",
            "operation not permitted",
            "not permitted",
            "access is denied",
            "you don't have permission",
            "you do not have permission",
            "root privileges",
        )
        return any(token in low for token in markers)

    def _apply_live_history_from_stat(self, stat: Optional[dict]) -> None:
        if not stat:
            self._live_reset_history()
            return
        ping = stat.get("history_ping") or []
        traffic = stat.get("history_traffic") or []
        try:
            ping_series = [float(v) if v is not None else None for v in ping]
        except Exception:
            ping_series = []
        try:
            traffic_series = [float(v) if v is not None else None for v in traffic]
        except Exception:
            traffic_series = []
        limit = int(max(10, self.live_history_max_points))
        self.live_ping_history = ping_series[-limit:]
        self.live_traffic_history = traffic_series[-limit:]
        self._refresh_live_charts()

    def _background_live_loop(self) -> None:
        while not self.bg_live_stop.is_set():
            started = time.time()
            devices = list(self.state.devices)
            if not devices:
                self.bg_live_stop.wait(1.0)
                continue

            timeout = float(self.cfg.get("monitoring", {}).get("target_ping_timeout_sec", 1.0))
            ping_map: Dict[str, tuple[Optional[float], float]] = {}
            workers = max(1, min(16, len(devices)))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {
                    pool.submit(self._probe_ping_once, dev.ip, timeout): dev.ip for dev in devices
                }
                for future in as_completed(futures):
                    ip = futures[future]
                    try:
                        ping_map[ip] = future.result()
                    except Exception:
                        ping_map[ip] = (None, 100.0)

            iface = self._background_monitor_iface()
            pcap_enabled = False
            pcap_error = ""
            traffic_duration = 0.0
            traffic_total_bps: Optional[float] = None
            talkers: Dict[str, tuple[int, int]] = {}
            has_pcap_tool = self._has_pcap_tool()
            if iface and has_pcap_tool:
                try:
                    traffic = run_interface_traffic(iface, count=220, duration_sec=1.2)
                    traffic_duration = float(max(0.001, traffic.duration_sec))
                    traffic_total_bps = (
                        float(traffic.bytes_per_sec) if traffic.bytes_per_sec is not None else None
                    )
                    talkers = self._extract_talkers(traffic)
                    # If selected interface is quiet (often virtual), try other active interfaces.
                    if not talkers and traffic.packets == 0:
                        for candidate in self._interfaces():
                            if candidate == iface:
                                continue
                            alt = run_interface_traffic(candidate, count=180, duration_sec=0.9)
                            alt_talkers = self._extract_talkers(alt)
                            if alt.packets > 0 or alt_talkers:
                                iface = candidate
                                traffic_duration = float(max(0.001, alt.duration_sec))
                                traffic_total_bps = (
                                    float(alt.bytes_per_sec)
                                    if alt.bytes_per_sec is not None
                                    else None
                                )
                                talkers = alt_talkers
                                break
                    pcap_enabled = True
                except Exception as exc:
                    raw_error = str(exc)
                    if self._pcap_permission_error(raw_error):
                        pcap_error = "no_admin"
                    else:
                        pcap_error = f"capture_error:{raw_error}"
            elif not has_pcap_tool:
                pcap_error = "no_tool"
            elif not iface:
                pcap_error = "no_iface"

            now = time.time()
            stats: Dict[str, dict] = {}
            with self.bg_live_lock:
                prev_stats = dict(self.device_live_stats)
            for dev in devices:
                ping_ms, loss = ping_map.get(dev.ip, (None, 100.0))
                byte_count = 0
                packet_count = 0
                bytes_per_sec: Optional[float] = None
                if dev.ip in talkers:
                    byte_count, packet_count = talkers[dev.ip]
                    if traffic_duration > 0.0:
                        bytes_per_sec = byte_count / traffic_duration
                elif pcap_enabled and dev.is_local and traffic_total_bps is not None:
                    # For local host, aggregate interface traffic is a reliable fallback.
                    bytes_per_sec = float(max(0.0, traffic_total_bps))
                prev = prev_stats.get(dev.ip) or {}
                history_ping = list(prev.get("history_ping") or [])
                history_traffic = list(prev.get("history_traffic") or [])
                history_ts = list(prev.get("history_ts") or [])
                history_ping.append(ping_ms)
                history_traffic.append(bytes_per_sec)
                history_ts.append(now)
                limit = int(max(10, self.live_history_max_points))
                if len(history_ping) > limit:
                    history_ping = history_ping[-limit:]
                if len(history_traffic) > limit:
                    history_traffic = history_traffic[-limit:]
                if len(history_ts) > limit:
                    history_ts = history_ts[-limit:]
                stats[dev.ip] = {
                    "ping_ms": ping_ms,
                    "loss": loss,
                    "traffic_bps": bytes_per_sec,
                    "traffic_bytes": byte_count,
                    "traffic_packets": packet_count,
                    "updated_at": now,
                    "iface": iface,
                    "pcap_enabled": pcap_enabled,
                    "pcap_error": pcap_error,
                    "history_ping": history_ping,
                    "history_traffic": history_traffic,
                    "history_ts": history_ts,
                }

            with self.bg_live_lock:
                self.device_live_stats = stats
                self.bg_live_iface = iface
                self.bg_live_pcap_enabled = pcap_enabled
                self.bg_live_last_error = pcap_error

            elapsed = time.time() - started
            wait_for = max(0.4, self.bg_live_interval_sec - elapsed)
            self.bg_live_stop.wait(wait_for)

    def _check_tools(self) -> None:
        if not self._has_pcap_tool():
            self._log(self._t("log_pcap_tool_missing"), level="WARN", scope="TOOLS")

    def _has_pcap_tool(self) -> bool:
        return bool(find_executable("tcpdump") or find_executable("tshark"))

    def _is_admin(self) -> bool:
        if os.name == "nt":
            try:
                import ctypes

                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            except Exception:
                return False
        return hasattr(os, "geteuid") and os.geteuid() == 0

    def _escape_osascript(self, text: str) -> str:
        return text.replace("\\", "\\\\").replace('"', '\\"')

    def _build_relaunch_command(self) -> tuple[str, list[str], str]:
        cwd = os.getcwd()
        exe = sys.executable
        if getattr(sys, "frozen", False):
            args = sys.argv[1:]
        else:
            script = os.path.abspath(sys.argv[0])
            args = [script] + sys.argv[1:]
        return exe, args, cwd

    def _relaunch_as_admin(self) -> bool:
        exe, args, cwd = self._build_relaunch_command()
        system = platform.system().lower()
        try:
            if system == "windows":
                import ctypes

                params = subprocess.list2cmdline(args)
                result = ctypes.windll.shell32.ShellExecuteW(
                    None, "runas", exe, params, cwd, 1
                )
                return result > 32
            if system == "darwin":
                cmd = " ".join(shlex.quote(x) for x in [exe] + args)
                terminal_cmd = f"cd {shlex.quote(cwd)}; sudo {cmd}"
                result2 = subprocess.run(
                    [
                        "osascript",
                        "-e",
                        'tell application "Terminal" to activate',
                        "-e",
                        f'tell application "Terminal" to do script "{self._escape_osascript(terminal_cmd)}"',
                    ],
                    check=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                return result2.returncode == 0
            pkexec = find_executable("pkexec")
            if pkexec:
                subprocess.Popen([pkexec, exe, *args], cwd=cwd)
                return True
        except Exception:
            return False
        return False

    def _ensure_pcap_privileges(self) -> bool:
        if self._is_admin():
            self._update_pcap_status_line()
            return True
        if not messagebox.askyesno(
            self._t("msg_admin_title"),
            self._t("msg_admin_request"),
        ):
            self._update_pcap_status_line()
            return False
        if self._relaunch_as_admin():
            self.root.destroy()
            return False
        messagebox.showerror(
            self._t("msg_error_title"),
            self._t("msg_admin_fail"),
        )
        self._update_pcap_status_line()
        return False

    def on_scan(self, scheduled: bool = False) -> bool:
        if self.scan_in_progress or self.action_busy:
            return False
        self.scan_in_progress = True
        self._cancel_scan_scheduler()
        cidr = self.cidr_var.get().strip() or None
        mode = self._profile_code_from_label(self.mode_var.get())
        self.profile_code = mode
        use_tcp_probe = mode == "extended"
        use_external = mode == "extended"
        ping_concurrency_override = None
        ping_timeout_override = None
        if mode == "quiet":
            use_tcp_probe = False
            use_external = False
            ping_concurrency_override = 32
            ping_timeout_override = 1.5

        started_at = time.time()
        self._save_app_settings(show_status=False)
        self._set_search_status("status_scanning")
        header = self._t("log_search_start")
        if scheduled:
            header = self._l("Запуск поиска устройств (планировщик)...", "Starting scheduled device scan...")
        self._log_block(
            header,
            [
                self._l(f"Профиль: {self.mode_var.get()}", f"Profile: {self.mode_var.get()}"),
                self._l(f"CIDR: {cidr or 'auto'}", f"CIDR: {cidr or 'auto'}"),
                self._l(
                    f"TCP-зондирование: {'да' if use_tcp_probe else 'нет'}",
                    f"TCP probe: {'yes' if use_tcp_probe else 'no'}",
                ),
                self._l(
                    f"Внешние утилиты: {'да' if use_external else 'нет'}",
                    f"External tools: {'yes' if use_external else 'no'}",
                ),
                self._l(
                    f"Параллельность ping: {ping_concurrency_override or self.cfg['discovery']['ping_concurrency']}",
                    f"Ping concurrency: {ping_concurrency_override or self.cfg['discovery']['ping_concurrency']}",
                ),
                self._l(
                    f"Таймаут ping, сек: {ping_timeout_override or self.cfg['discovery']['ping_timeout_sec']}",
                    f"Ping timeout, sec: {ping_timeout_override or self.cfg['discovery']['ping_timeout_sec']}",
                ),
            ],
            scope="DISCOVERY",
        )

        def run():
            return run_discovery(
                self.state,
                self.config_path,
                cidr,
                use_tcp_probe,
                use_external,
                ping_concurrency_override=ping_concurrency_override,
                ping_timeout_override=ping_timeout_override,
            )

        def done(result, error):
            if error:
                self._log(
                    self._l(
                        f"Сканирование завершилось ошибкой: {error}",
                        f"Scan failed: {error}",
                    ),
                    level="ERROR",
                    scope="DISCOVERY",
                )
                if not scheduled:
                    messagebox.showerror(
                        self._t("msg_error_title"),
                        self._t("msg_scan_failed_fmt", error=error),
                    )
                self._set_search_status("status_error")
                self.scan_in_progress = False
                self._restart_scan_scheduler()
                return
            self._populate_devices(result)
            self._set_search_status("status_found_fmt", count=len(result))
            elapsed = time.time() - started_at
            self._log(
                self._l(
                    f"Поиск завершён за {elapsed:.2f} сек. Найдено: {len(result)}",
                    f"Scan finished in {elapsed:.2f} sec. Found: {len(result)}",
                ),
                level="SUCCESS",
                scope="DISCOVERY",
            )
            self._log_device_summary(result, scope="DISCOVERY")
            self._start_background_live_monitor()
            self._auto_analyze(result, reason="scheduled" if scheduled else "scan")

        self._run_async(run, done)
        return True

    def _finalize_scan_cycle(self, reason: str = "scan") -> None:
        changes = self._update_history()
        alerts = self._run_alert_rules(changes)
        if bool(self.reports_auto_var.get()) if hasattr(self, "reports_auto_var") else False:
            self._generate_report_async(
                reason=f"auto_{reason}",
                changes=changes,
                alerts=alerts,
            )
        self.scan_in_progress = False
        self._save_app_settings(show_status=False)
        self._start_background_live_monitor()
        self._restart_scan_scheduler()

    def _on_auto_analyze_progress(self, device: Device, done: int, total: int) -> None:
        merge_devices(self.state, [device])
        self._populate_devices(self.state.devices, preserve_selection=True)
        self._set_search_status("status_auto_progress_fmt", done=done, total=total)

    def _on_auto_analyze_item_error(self, ip: str, error: str, done: int, total: int) -> None:
        self._log(
            self._t("log_auto_item_failed_fmt", ip=ip, error=error),
            level="WARN",
            scope="IDENTIFY",
        )
        self._set_search_status("status_auto_progress_fmt", done=done, total=total)

    def _auto_analyze(self, devices: List[Device], reason: str = "scan") -> None:
        if not devices:
            self._finalize_scan_cycle(reason=reason)
            return
        started_at = time.time()
        self._log_block(
            self._t("log_auto_start"),
            [
                self._l(f"Устройств для анализа: {len(devices)}", f"Devices to analyze: {len(devices)}"),
                self._l("Режим: лёгкий (без nmap)", "Mode: light (without nmap)"),
            ],
            scope="IDENTIFY",
        )
        self._start_analysis_progress()
        total = len(devices)
        self._set_search_status("status_auto_progress_fmt", done=0, total=total)

        def run():
            cfg = load_config(self.config_path)
            ident = cfg.get("identification", {})
            ports = ident.get("port_scan_ports", [])
            timeout_sec = float(ident.get("port_scan_timeout_sec", 0.6))
            risk_ports = ident.get("risk_ports")
            nmap_timeout_sec = float(ident.get("nmap_timeout_sec", 60.0))
            workers = max(1, min(8, total))
            completed = 0
            updated_devices: List[Device] = []
            item_errors: List[tuple[str, str]] = []

            def _identify_one(dev: Device) -> Device:
                return identify_device(
                    dev,
                    ports,
                    timeout_sec,
                    risk_ports,
                    use_nmap=False,
                    nmap_timeout_sec=nmap_timeout_sec,
                )

            with ThreadPoolExecutor(max_workers=workers) as pool:
                future_map = {pool.submit(_identify_one, dev): dev.ip for dev in devices}
                for future in as_completed(future_map):
                    completed += 1
                    ip = future_map[future]
                    try:
                        updated = future.result()
                        updated_devices.append(updated)
                        self.root.after(
                            0,
                            self._on_auto_analyze_progress,
                            updated,
                            completed,
                            total,
                        )
                    except Exception as exc:
                        error_text = str(exc)
                        item_errors.append((ip, error_text))
                        self.root.after(
                            0,
                            self._on_auto_analyze_item_error,
                            ip,
                            error_text,
                            completed,
                            total,
                        )
            return updated_devices, item_errors

        def done(result, error):
            if error:
                self._log(
                    self._t("log_auto_failed_fmt", error=error),
                    level="ERROR",
                    scope="IDENTIFY",
                )
                self._stop_analysis_progress("status_error")
                self._finalize_scan_cycle(reason=reason)
                return
            updated_devices, item_errors = result
            merge_devices(self.state, updated_devices)
            self._populate_devices(self.state.devices, preserve_selection=True)
            elapsed = time.time() - started_at
            self._log(
                self._l(
                    f"Автоанализ завершён за {elapsed:.2f} сек. Обновлено: {len(updated_devices)}",
                    f"Auto analysis finished in {elapsed:.2f} sec. Updated: {len(updated_devices)}",
                ),
                level="SUCCESS",
                scope="IDENTIFY",
            )
            if item_errors:
                self._log(
                    self._l(
                        f"Ошибок определения: {len(item_errors)}",
                        f"Identification errors: {len(item_errors)}",
                    ),
                    level="WARN",
                    scope="IDENTIFY",
                )
            self._log_device_summary(self.state.devices, scope="IDENTIFY")
            self._stop_analysis_progress("status_auto_done")
            self._finalize_scan_cycle(reason=reason)

        self._run_async(run, done)

    def on_export_selected(self) -> None:
        devices = self._selected_devices()
        if not devices:
            messagebox.showinfo(
                self._t("msg_no_selection_title"),
                self._t("msg_no_selection_multi"),
            )
            return
        self._export_devices(devices)

    def on_export_all(self) -> None:
        if not self.state.devices:
            messagebox.showinfo(
                self._t("msg_no_data_title"),
                self._t("msg_no_data_export"),
            )
            return
        self._export_devices(self.state.devices)

    def _export_devices(self, devices: List[Device]) -> None:
        path = filedialog.asksaveasfilename(
            title=self._t("msg_export_title"),
            defaultextension=".pdf",
            filetypes=[
                ("PDF", "*.pdf"),
                ("HTML", "*.html"),
                ("JSON", "*.json"),
                ("CSV", "*.csv"),
            ],
        )
        if not path:
            return
        try:
            run_export(devices, path)
            self._log(self._t("log_exported_fmt", path=path), level="SUCCESS", scope="EXPORT")
            if messagebox.askyesno(
                self._t("msg_export_title"),
                self._t("msg_export_done_open"),
            ):
                self._open_file(path)
        except Exception as exc:
            messagebox.showerror(
                self._t("msg_error_title"),
                self._t("msg_export_failed_fmt", error=exc),
            )

    def _open_file(self, path: str) -> None:
        system = platform.system().lower()
        try:
            if system == "darwin":
                subprocess.run(["open", path], check=False)
                return
            if system == "windows":
                os.startfile(path)  # type: ignore[attr-defined]
                return
            if system == "linux":
                opener = find_executable("xdg-open")
                if opener:
                    subprocess.run([opener, path], check=False)
                    return
            raise RuntimeError(self._t("msg_no_opener"))
        except Exception as exc:
            messagebox.showerror(
                self._t("msg_error_title"),
                self._t("msg_open_failed_fmt", error=exc),
            )

    def on_select_device(self, _event=None) -> None:
        devices = self._selected_devices()
        self.selected_count_label.configure(
            text=self._t("label_selected_count_fmt", count=len(devices))
        )
        if not devices:
            self.selected_label.configure(text=self._t("label_select_device"))
            return
        first = devices[0]
        name = first.device_name or first.hostname or first.ip
        dtype = first.device_type or "-"
        local = self._t("label_local_suffix") if first.is_local else ""
        extra = self._t("label_multiple_suffix") if len(devices) > 1 else ""
        self.selected_label.configure(text=f"{name} — {dtype}{local}{extra}")
        display = f"{name} ({first.ip})"
        if hasattr(self, "action_device_values") and display in self.action_device_values:
            self.action_device_var.set(display)

    def on_action_device_selected(self, _event=None) -> None:
        display = self.action_device_var.get()
        ip = None
        if hasattr(self, "action_device_values"):
            ip = self.action_device_values.get(display)
        if ip:
            self._update_selected_label_by_ip(ip)

    def _format_bytes_live(self, value: float) -> str:
        size = float(max(0.0, value))
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if size < 1024.0:
                return f"{size:.1f} {unit}"
            size /= 1024.0
        return f"{size:.1f} PB"

    def _format_speed_with_unit(self, bytes_per_sec: float) -> str:
        value = float(max(0.0, bytes_per_sec))
        mode = self._normalize_speed_unit(self.traffic_speed_unit)
        if mode == "KB/S":
            return f"{value / 1024.0:.2f} {self._t('unit_kbps')}"
        if mode == "MB/S":
            return f"{value / (1024.0 * 1024.0):.2f} {self._t('unit_mbps')}"
        if mode == "MBIT/S":
            return f"{(value * 8.0) / 1_000_000.0:.2f} {self._t('unit_mbitps')}"
        return f"{value:.1f} {self._t('unit_bps')}"

    def _live_selected_interface(self) -> str:
        iface = self.pcap_iface_var.get().strip() if hasattr(self, "pcap_iface_var") else ""
        if not iface or self._is_universal_iface(iface):
            iface = self.live_last_iface or (self.iface_var.get().strip() if hasattr(self, "iface_var") else "")
        return iface

    def _live_reset_history(self) -> None:
        self.live_ping_history = []
        self.live_traffic_history = []
        self._refresh_live_charts()

    def _draw_live_chart(
        self,
        canvas: tk.Canvas,
        values: list[Optional[float]],
        title: str,
        line_color: str,
    ) -> None:
        if canvas is None or not canvas.winfo_exists():
            return
        colors = self._theme_palette()
        try:
            width = max(80, int(canvas.winfo_width()))
            height = max(54, int(canvas.winfo_height()))
        except Exception:
            width, height = 220, 90
        canvas.delete("all")
        canvas.configure(bg=colors["panel"], highlightthickness=0, bd=0)
        canvas.create_rectangle(
            1,
            1,
            width - 1,
            height - 1,
            outline=colors["border"],
            width=1,
        )

        pad_left = 8
        pad_right = 8
        pad_top = 16
        pad_bottom = 10
        x0 = pad_left
        y0 = pad_top
        x1 = width - pad_right
        y1 = height - pad_bottom
        if x1 <= x0 or y1 <= y0:
            return

        canvas.create_text(
            x0,
            5,
            text=title,
            anchor="nw",
            fill=colors["muted"],
            font=("TkDefaultFont", 8),
        )
        for step in range(1, 4):
            y = y0 + ((y1 - y0) * step / 4.0)
            canvas.create_line(x0, y, x1, y, fill=colors["border"], width=1)

        valid = [v for v in values if v is not None and v >= 0.0]
        if not valid:
            canvas.create_text(
                (x0 + x1) / 2.0,
                (y0 + y1) / 2.0,
                text=self._t("live_no_data"),
                fill=colors["muted"],
                font=("TkDefaultFont", 9),
            )
            return

        min_v = min(valid)
        max_v = max(valid)
        if max_v <= min_v:
            min_v = 0.0
            max_v = max(1.0, max_v)
        span = max(1e-6, max_v - min_v)

        canvas.create_text(
            x1,
            5,
            text=f"{valid[-1]:.1f}",
            anchor="ne",
            fill=colors["text"],
            font=("TkDefaultFont", 8, "bold"),
        )

        n = len(values)
        segments: list[list[float]] = []
        current: list[float] = []
        for idx, value in enumerate(values):
            x = x0 if n <= 1 else x0 + (x1 - x0) * (idx / float(n - 1))
            if value is None or value < 0.0:
                if len(current) >= 4:
                    segments.append(current)
                current = []
                continue
            y = y1 - ((value - min_v) / span) * (y1 - y0)
            current.extend([x, y])
        if len(current) >= 4:
            segments.append(current)
        for points in segments:
            canvas.create_line(
                points,
                fill=line_color,
                width=2,
                smooth=True,
            )

    def _refresh_live_charts(self) -> None:
        if hasattr(self, "live_ping_canvas"):
            self._draw_live_chart(
                self.live_ping_canvas,
                self.live_ping_history,
                self._t("live_graph_ping"),
                "#60a5fa",
            )
        if hasattr(self, "live_traffic_canvas"):
            self._draw_live_chart(
                self.live_traffic_canvas,
                self.live_traffic_history,
                self._t("live_graph_traffic"),
                "#34d399",
            )

    def _append_live_log(self, text: str, level: str = "INFO") -> None:
        widget = getattr(self, "live_log", None)
        if widget is None:
            return
        self._write_log_entry(widget, text, level=level, scope="LIVE")

    def _set_live_controls_state(self) -> None:
        running = bool(self.live_running)
        if hasattr(self, "live_status_var"):
            self.live_status_var.set(
                self._t("live_status_running") if running else self._t("live_status_idle")
            )
        if hasattr(self, "live_start_button"):
            self.live_start_button.configure(state="disabled" if running else "normal")
        if hasattr(self, "live_stop_button"):
            self.live_stop_button.configure(state="normal" if running else "disabled")

    def _live_device(self) -> Optional[Device]:
        ip = self.live_device_ip.strip()
        if not ip:
            return None
        for dev in self.state.devices:
            if dev.ip == ip:
                return dev
        return None

    def _cancel_live_poll(self) -> None:
        if self.live_after_id is None:
            return
        try:
            self.root.after_cancel(self.live_after_id)
        except Exception:
            pass
        self.live_after_id = None

    def _schedule_live_poll(self) -> None:
        self._cancel_live_poll()
        if not self.live_running:
            return
        self.live_after_id = self.root.after(self.live_poll_interval_ms, self._live_poll_once)

    def _on_live_window_close(self) -> None:
        self.live_running = False
        self._cancel_live_poll()
        window = self.live_window
        self.live_window = None
        self.live_warned_no_pcap = False
        if window is not None:
            try:
                window.destroy()
            except Exception:
                pass

    def _start_live_monitor(self) -> None:
        if not self.live_window or not self.live_window.winfo_exists():
            return
        if self.live_running:
            return
        self.live_running = True
        self.live_warned_no_pcap = False
        self._set_live_controls_state()
        self._append_live_log(
            self._l(
                "Мониторинг устройства запущен",
                "Device live monitoring started",
            ),
            level="SUCCESS",
        )
        self._live_poll_once()

    def _stop_live_monitor(self) -> None:
        if not self.live_running:
            return
        self.live_running = False
        self._cancel_live_poll()
        self._set_live_controls_state()
        self._append_live_log(
            self._l(
                "Мониторинг устройства остановлен",
                "Device live monitoring stopped",
            ),
            level="INFO",
        )

    def _live_poll_once(self) -> None:
        if not self.live_running:
            return
        if not self.live_window or not self.live_window.winfo_exists():
            self.live_running = False
            return
        device = self._live_device()
        if not device:
            self._append_live_log(
                self._l("Устройство больше не найдено в списке", "Device no longer found"),
                level="WARN",
            )
            self._stop_live_monitor()
            return
        stat = self._read_live_stat(device.ip)
        if not stat:
            if hasattr(self, "live_ping_value_var"):
                self.live_ping_value_var.set(self._t("live_no_data"))
            if hasattr(self, "live_loss_value_var"):
                self.live_loss_value_var.set(self._t("live_no_data"))
            if hasattr(self, "live_traffic_value_var"):
                self.live_traffic_value_var.set(self._t("live_no_data"))
            if hasattr(self, "live_packets_value_var"):
                self.live_packets_value_var.set(self._t("live_no_data"))
            if hasattr(self, "live_updated_value_var"):
                self.live_updated_value_var.set("-")
            self._apply_live_history_from_stat(None)
            self._schedule_live_poll()
            return

        ping_ms = stat.get("ping_ms")
        loss = float(stat.get("loss", 100.0))
        traffic_bps = stat.get("traffic_bps")
        traffic_packets = int(stat.get("traffic_packets", 0))
        iface = str(stat.get("iface", "")).strip()
        pcap_enabled = bool(stat.get("pcap_enabled", False))
        pcap_error = str(stat.get("pcap_error", "") or "")

        if hasattr(self, "live_ping_value_var"):
            if ping_ms is None:
                self.live_ping_value_var.set(self._t("live_no_data"))
            else:
                self.live_ping_value_var.set(f"{float(ping_ms):.1f} ms")
        if hasattr(self, "live_loss_value_var"):
            self.live_loss_value_var.set(f"{loss:.1f}%")
        if hasattr(self, "live_iface_value_var"):
            self.live_iface_value_var.set(iface or self._t("pcap_status_iface_auto"))
        if hasattr(self, "live_traffic_value_var"):
            if traffic_bps is None and pcap_error == "no_tool":
                self.live_traffic_value_var.set(self._t("live_need_tool"))
            elif traffic_bps is None and pcap_error == "no_admin":
                self.live_traffic_value_var.set(self._t("live_need_admin"))
            elif traffic_bps is None:
                self.live_traffic_value_var.set(self._t("live_no_data"))
            else:
                self.live_traffic_value_var.set(
                    self._format_speed_with_unit(float(traffic_bps or 0.0))
                )
        if hasattr(self, "live_packets_value_var"):
            self.live_packets_value_var.set(str(traffic_packets))

        if pcap_error and not self.live_warned_no_pcap:
            if pcap_error == "no_admin":
                self._append_live_log(self._t("live_need_admin"), level="WARN")
                self.live_warned_no_pcap = True
            elif pcap_error == "no_tool":
                self._append_live_log(self._t("live_need_tool"), level="WARN")
                self.live_warned_no_pcap = True

        updated_at = float(stat.get("updated_at", 0.0) or 0.0)
        if hasattr(self, "live_updated_value_var"):
            if updated_at > 0:
                self.live_updated_value_var.set(
                    datetime.fromtimestamp(updated_at).strftime("%H:%M:%S")
                )
            else:
                self.live_updated_value_var.set("-")

        self._apply_live_history_from_stat(stat)
        self._schedule_live_poll()

    def _auto_live_target_device(self) -> Optional[Device]:
        selected = self._selected_device_single()
        if selected:
            return selected
        for dev in self.state.devices:
            if dev.is_local:
                return dev
        return self.state.devices[0] if self.state.devices else None

    def _append_live_view_log(self, ip: str, text: str, level: str = "INFO") -> None:
        view = self.live_views.get(ip)
        if not view:
            return
        widget = view.get("log")
        if widget is None:
            return
        self._write_log_entry(widget, text, level=level, scope="LIVE")

    def _set_live_view_controls_state(self, ip: str) -> None:
        view = self.live_views.get(ip)
        if not view:
            return
        running = bool(view.get("running"))
        status_var = view.get("status_var")
        if status_var is not None:
            status_var.set(self._t("live_status_running") if running else self._t("live_status_idle"))
        start_button = view.get("start_button")
        stop_button = view.get("stop_button")
        if start_button is not None:
            start_button.configure(state="disabled" if running else "normal")
        if stop_button is not None:
            stop_button.configure(state="normal" if running else "disabled")

    def _cancel_live_view_poll(self, ip: str, view: Optional[dict] = None) -> None:
        ctx = view or self.live_views.get(ip)
        if not ctx:
            return
        after_id = ctx.get("after_id")
        if after_id is None:
            return
        try:
            self.root.after_cancel(after_id)
        except Exception:
            pass
        ctx["after_id"] = None

    def _schedule_live_view_poll(self, ip: str) -> None:
        view = self.live_views.get(ip)
        if not view or not view.get("running"):
            return
        self._cancel_live_view_poll(ip, view=view)
        view["after_id"] = self.root.after(
            self.live_poll_interval_ms, lambda dev_ip=ip: self._live_view_poll_once(dev_ip)
        )

    def _apply_live_view_history_from_stat(self, ip: str, stat: Optional[dict]) -> None:
        view = self.live_views.get(ip)
        if not view:
            return
        if not stat:
            view["history_ping"] = []
            view["history_traffic"] = []
            self._refresh_live_view_charts(ip)
            return
        try:
            ping_series = [
                float(v) if v is not None else None
                for v in (stat.get("history_ping") or [])
            ]
        except Exception:
            ping_series = []
        try:
            traffic_series = [
                float(v) if v is not None else None
                for v in (stat.get("history_traffic") or [])
            ]
        except Exception:
            traffic_series = []
        limit = int(max(10, self.live_history_max_points))
        view["history_ping"] = ping_series[-limit:]
        view["history_traffic"] = traffic_series[-limit:]
        self._refresh_live_view_charts(ip)

    def _refresh_live_view_charts(self, ip: str) -> None:
        view = self.live_views.get(ip)
        if not view:
            return
        ping_canvas = view.get("ping_canvas")
        traffic_canvas = view.get("traffic_canvas")
        if ping_canvas is not None:
            self._draw_live_chart(
                ping_canvas,
                list(view.get("history_ping", [])),
                self._t("live_graph_ping"),
                "#60a5fa",
            )
        if traffic_canvas is not None:
            self._draw_live_chart(
                traffic_canvas,
                list(view.get("history_traffic", [])),
                self._t("live_graph_traffic"),
                "#34d399",
            )

    def _close_live_view(self, ip: str) -> None:
        view = self.live_views.pop(ip, None)
        if not view:
            return
        self._cancel_live_view_poll(ip, view=view)
        window = view.get("window")
        if window is not None and window.winfo_exists():
            try:
                window.destroy()
            except Exception:
                pass

    def _close_all_live_views(self) -> None:
        for ip in list(self.live_views.keys()):
            self._close_live_view(ip)

    def _start_live_view(self, ip: str) -> None:
        view = self.live_views.get(ip)
        if not view:
            return
        if view.get("running"):
            return
        view["running"] = True
        view["warned_no_pcap"] = False
        self._set_live_view_controls_state(ip)
        self._append_live_view_log(
            ip,
            self._l("Мониторинг устройства запущен", "Device live monitoring started"),
            level="SUCCESS",
        )
        self._live_view_poll_once(ip)

    def _stop_live_view(self, ip: str) -> None:
        view = self.live_views.get(ip)
        if not view:
            return
        if not view.get("running"):
            return
        view["running"] = False
        self._cancel_live_view_poll(ip, view=view)
        self._set_live_view_controls_state(ip)
        self._append_live_view_log(
            ip,
            self._l("Мониторинг устройства остановлен", "Device live monitoring stopped"),
            level="INFO",
        )

    def _live_view_poll_once(self, ip: str) -> None:
        view = self.live_views.get(ip)
        if not view:
            return
        window = view.get("window")
        if window is None or not window.winfo_exists():
            self._close_live_view(ip)
            return
        if not view.get("running"):
            return

        stat = self._read_live_stat(ip)
        ping_var = view.get("ping_var")
        loss_var = view.get("loss_var")
        traffic_var = view.get("traffic_var")
        packets_var = view.get("packets_var")
        updated_var = view.get("updated_var")
        iface_var = view.get("iface_var")

        if not stat:
            if ping_var is not None:
                ping_var.set(self._t("live_no_data"))
            if loss_var is not None:
                loss_var.set(self._t("live_no_data"))
            if traffic_var is not None:
                traffic_var.set(self._t("live_no_data"))
            if packets_var is not None:
                packets_var.set(self._t("live_no_data"))
            if updated_var is not None:
                updated_var.set("-")
            self._apply_live_view_history_from_stat(ip, None)
            self._schedule_live_view_poll(ip)
            return

        ping_ms = stat.get("ping_ms")
        loss = float(stat.get("loss", 100.0))
        traffic_bps = stat.get("traffic_bps")
        traffic_packets = int(stat.get("traffic_packets", 0))
        iface = str(stat.get("iface", "")).strip()
        pcap_error = str(stat.get("pcap_error", "") or "")

        if ping_var is not None:
            if ping_ms is None:
                ping_var.set(self._t("live_no_data"))
            else:
                ping_var.set(f"{float(ping_ms):.1f} ms")
        if loss_var is not None:
            loss_var.set(f"{loss:.1f}%")
        if iface_var is not None:
            iface_var.set(iface or self._t("pcap_status_iface_auto"))
        if traffic_var is not None:
            if traffic_bps is None and pcap_error == "no_tool":
                traffic_var.set(self._t("live_need_tool"))
            elif traffic_bps is None and pcap_error == "no_admin":
                traffic_var.set(self._t("live_need_admin"))
            elif traffic_bps is None:
                traffic_var.set(self._t("live_no_data"))
            else:
                traffic_var.set(self._format_speed_with_unit(float(traffic_bps or 0.0)))
        if packets_var is not None:
            packets_var.set(str(traffic_packets))
        if updated_var is not None:
            updated_at = float(stat.get("updated_at", 0.0) or 0.0)
            if updated_at > 0:
                updated_var.set(datetime.fromtimestamp(updated_at).strftime("%H:%M:%S"))
            else:
                updated_var.set("-")

        if pcap_error and not bool(view.get("warned_no_pcap")):
            if pcap_error == "no_admin":
                self._append_live_view_log(ip, self._t("live_need_admin"), level="WARN")
                view["warned_no_pcap"] = True
            elif pcap_error == "no_tool":
                self._append_live_view_log(ip, self._t("live_need_tool"), level="WARN")
                view["warned_no_pcap"] = True

        self._apply_live_view_history_from_stat(ip, stat)
        self._schedule_live_view_poll(ip)

    def _open_live_for_device(self, device: Device, auto_start: bool = True) -> None:
        existing = self.live_views.get(device.ip)
        if existing:
            window = existing.get("window")
            if window is not None and window.winfo_exists():
                try:
                    window.deiconify()
                    window.lift()
                    window.focus_force()
                except Exception:
                    pass
                if auto_start:
                    self._start_live_view(device.ip)
                return
            self.live_views.pop(device.ip, None)

        colors = self._theme_palette()
        window = tk.Toplevel(self.root)
        title_name = device.device_name or device.hostname or device.ip
        window.title(self._t("live_window_title_fmt", name=title_name))
        window.geometry("620x430")
        window.minsize(520, 360)
        window.configure(bg=colors["bg"])

        frame = ttk.Frame(window, padding=10)
        frame.pack(fill=tk.BOTH, expand=True)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(4, weight=1)

        summary = ttk.Label(
            frame,
            text=f"{title_name} ({device.ip})",
            font=("TkDefaultFont", 11, "bold"),
        )
        summary.grid(row=0, column=0, sticky="w")

        stats = ttk.Frame(frame)
        stats.grid(row=1, column=0, sticky="ew", pady=(8, 8))
        stats.columnconfigure(1, weight=1)
        stats.columnconfigure(3, weight=1)

        status_var = tk.StringVar(value=self._t("live_status_idle"))
        ping_var = tk.StringVar(value=self._t("live_no_data"))
        loss_var = tk.StringVar(value=self._t("live_no_data"))
        traffic_var = tk.StringVar(value=self._t("live_no_data"))
        packets_var = tk.StringVar(value=self._t("live_no_data"))
        updated_var = tk.StringVar(value="-")
        iface_var = tk.StringVar(value=self._live_selected_interface() or "-")

        fields = [
            (self._t("label_device"), title_name),
            ("IP", device.ip),
            ("MAC", device.mac or "-"),
            (self._t("col_type"), device.device_type or "-"),
            (self._t("col_vendor"), device.vendor or "-"),
            ("OS", device.os_name or "-"),
            (self._t("live_ping"), ping_var),
            (self._t("live_loss"), loss_var),
            (self._t("live_traffic"), traffic_var),
            (self._t("live_packets"), packets_var),
            (self._t("live_iface"), iface_var),
            (self._t("live_updated"), updated_var),
        ]
        for idx, (label, value) in enumerate(fields):
            row = idx // 2
            col = (idx % 2) * 2
            ttk.Label(stats, text=f"{label}:").grid(
                row=row, column=col, sticky="w", padx=(0, 6), pady=2
            )
            if isinstance(value, tk.StringVar):
                ttk.Label(stats, textvariable=value).grid(
                    row=row, column=col + 1, sticky="w", pady=2
                )
            else:
                ttk.Label(stats, text=value).grid(row=row, column=col + 1, sticky="w", pady=2)

        status_line = ttk.Label(frame, textvariable=status_var)
        status_line.grid(row=2, column=0, sticky="w")

        charts = ttk.Frame(frame)
        charts.grid(row=3, column=0, sticky="ew", pady=(6, 6))
        charts.columnconfigure(0, weight=1)
        charts.columnconfigure(1, weight=1)
        ping_canvas = tk.Canvas(charts, height=92, highlightthickness=0, bd=0)
        ping_canvas.grid(row=0, column=0, sticky="ew", padx=(0, 4))
        traffic_canvas = tk.Canvas(charts, height=92, highlightthickness=0, bd=0)
        traffic_canvas.grid(row=0, column=1, sticky="ew", padx=(4, 0))

        log_frame = ttk.Frame(frame)
        log_frame.grid(row=4, column=0, sticky="nsew", pady=(2, 8))
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)
        live_log = tk.Text(
            log_frame,
            height=8,
            wrap=tk.WORD,
            relief="flat",
            bd=0,
            highlightthickness=0,
            bg=colors["card"],
            fg=colors["text"],
            insertbackground=colors["text"],
        )
        live_log.grid(row=0, column=0, sticky="nsew", padx=(0, 2))
        live_scroll = self._ctk_scrollbar(log_frame, command=live_log.yview)
        live_log.configure(yscrollcommand=live_scroll.set)
        live_scroll.grid(row=0, column=1, sticky="ns")
        self._configure_log_tags(live_log)
        self._bind_mousewheel_widget(live_log)

        buttons = ttk.Frame(frame)
        buttons.grid(row=5, column=0, sticky="ew")
        start_button = self._ctk_button(
            buttons, "live_start", command=lambda ip=device.ip: self._start_live_view(ip)
        )
        start_button.pack(side=tk.LEFT)
        stop_button = self._ctk_button(
            buttons, "live_stop", command=lambda ip=device.ip: self._stop_live_view(ip)
        )
        stop_button.pack(side=tk.LEFT, padx=6)
        close_button = self._ctk_button(
            buttons, "live_close", command=lambda ip=device.ip: self._close_live_view(ip)
        )
        close_button.pack(side=tk.RIGHT)

        self.live_views[device.ip] = {
            "window": window,
            "running": False,
            "after_id": None,
            "warned_no_pcap": False,
            "status_var": status_var,
            "ping_var": ping_var,
            "loss_var": loss_var,
            "traffic_var": traffic_var,
            "packets_var": packets_var,
            "updated_var": updated_var,
            "iface_var": iface_var,
            "ping_canvas": ping_canvas,
            "traffic_canvas": traffic_canvas,
            "history_ping": [],
            "history_traffic": [],
            "log": live_log,
            "start_button": start_button,
            "stop_button": stop_button,
            "close_button": close_button,
        }
        window.protocol("WM_DELETE_WINDOW", lambda ip=device.ip: self._close_live_view(ip))
        ping_canvas.bind(
            "<Configure>", lambda _e, ip=device.ip: self._refresh_live_view_charts(ip)
        )
        traffic_canvas.bind(
            "<Configure>", lambda _e, ip=device.ip: self._refresh_live_view_charts(ip)
        )
        self._apply_live_view_history_from_stat(device.ip, self._read_live_stat(device.ip))
        self._set_live_view_controls_state(device.ip)
        self._append_live_view_log(
            device.ip,
            self._l("Открыты свойства устройства.", "Device properties opened."),
            level="INFO",
        )
        if auto_start:
            self._start_live_view(device.ip)

    def on_open_device_live(self, auto_start: bool = True) -> None:
        devices = self._selected_devices()
        if not devices:
            single = self._action_selected_device() or self._auto_live_target_device()
            if single:
                devices = [single]
        if not devices:
            messagebox.showinfo(
                self._t("msg_no_selection_title"),
                self._t("msg_no_selection_device"),
            )
            return
        seen: set[str] = set()
        for device in devices:
            if device.ip in seen:
                continue
            seen.add(device.ip)
            self._open_live_for_device(device, auto_start=auto_start)

    def on_health_check(self) -> None:
        if self.action_busy:
            return
        self._clear_action_log()
        dns_host = self.health_dns_var.get().strip() or "example.com"
        internet_ip = self.health_ip_var.get().strip() or "1.1.1.1"
        started_at = time.time()
        self._action_log(
            self._l("Запуск Health-check", "Starting health-check"),
            scope="HEALTH",
            mirror_main=True,
        )
        self._action_log(
            self._l(
                f"Параметры: DNS={dns_host}, Internet IP={internet_ip}",
                f"Params: DNS={dns_host}, Internet IP={internet_ip}",
            ),
            level="DEBUG",
            scope="HEALTH",
            mirror_main=True,
        )
        self._set_action_busy(True, self._t("status_action_health"))

        def run():
            return run_health_check(dns_host=dns_host, internet_ip=internet_ip)

        def done(result, error):
            try:
                if error:
                    self._action_log(
                        self._l(
                            f"Health-check завершился ошибкой: {error}",
                            f"Health-check failed: {error}",
                        ),
                        level="ERROR",
                        scope="HEALTH",
                        mirror_main=True,
                    )
                    messagebox.showerror(
                        self._t("msg_error_title"),
                        self._t("msg_health_failed_fmt", error=error),
                    )
                    return
                save_health_result(result)
                elapsed = time.time() - started_at
                details = [
                    self._l(f"Длительность: {elapsed:.2f} сек", f"Duration: {elapsed:.2f} sec"),
                    self._l(
                        f"Шлюз: {result.gateway_ip or '-'}",
                        f"Gateway: {result.gateway_ip or '-'}",
                    ),
                    self._l(
                        f"DNS: {'OK' if result.dns_ok else 'ошибка'}",
                        f"DNS: {'OK' if result.dns_ok else 'error'}",
                    ),
                    self._l(
                        f"Интернет IP: {result.internet_ip or '-'}",
                        f"Internet IP: {result.internet_ip or '-'}",
                    ),
                    self._l(
                        f"Ошибок: {len(result.errors)}",
                        f"Errors: {len(result.errors)}",
                    ),
                ]
                self._action_log(
                    "\n".join([self._l("Health-check завершён", "Health-check completed")] + [f"- {line}" for line in details]),
                    level="SUCCESS",
                    scope="HEALTH",
                    mirror_main=True,
                )
                self._action_log(render_health_result(result), scope="HEALTH", mirror_main=True)
            finally:
                self._set_action_busy(False)

        self._run_async(run, done)

    def on_ping(self) -> None:
        if self.action_busy:
            return
        device = self._action_selected_device()
        if not device:
            messagebox.showinfo(
                self._t("msg_no_selection_title"),
                self._t("msg_no_selection_device"),
            )
            return
        self._clear_action_log()
        started_at = time.time()
        self._set_action_busy(True, self._t("status_action_ping"))
        count = int(self.cfg["monitoring"]["target_ping_count"])
        timeout = float(self.cfg["monitoring"]["target_ping_timeout_sec"])
        target_name = device.device_name or device.hostname or device.ip
        self._action_log(
            self._l(
                f"Запуск Ping для {target_name} ({device.ip})",
                f"Starting Ping for {target_name} ({device.ip})",
            ),
            scope="PING",
            mirror_main=True,
        )
        self._action_log(
            self._l(
                f"Параметры: count={count}, timeout={timeout:.2f} сек, MAC={device.mac or '-'}",
                f"Params: count={count}, timeout={timeout:.2f} sec, MAC={device.mac or '-'}",
            ),
            level="DEBUG",
            scope="PING",
            mirror_main=True,
        )

        def run():
            return run_target_monitor(device.ip, count, timeout)

        def done(result, error):
            try:
                if error:
                    self._action_log(
                        self._l(
                            f"Ping завершился ошибкой: {error}",
                            f"Ping failed: {error}",
                        ),
                        level="ERROR",
                        scope="PING",
                        mirror_main=True,
                    )
                    messagebox.showerror(
                        self._t("msg_error_title"),
                        self._t("msg_ping_failed_fmt", error=error),
                    )
                    return
                elapsed = time.time() - started_at
                self._action_log(
                    self._l(
                        f"Ping завершён за {elapsed:.2f} сек. Потери: {result.packet_loss:.1f}%",
                        f"Ping completed in {elapsed:.2f} sec. Loss: {result.packet_loss:.1f}%",
                    ),
                    level="SUCCESS",
                    scope="PING",
                    mirror_main=True,
                )
                self._action_log(render_monitor_result(result), scope="PING", mirror_main=True)
            finally:
                self._set_action_busy(False)

        self._run_async(run, done)

    def on_iface_rate(self) -> None:
        if self.action_busy:
            return
        iface = self.iface_var.get().strip() or None
        self._clear_action_log()
        started_at = time.time()
        try:
            interval = float(self.iface_interval_var.get().strip())
        except ValueError:
            interval = float(self.cfg["monitoring"]["iface_interval_sec"])
        interval = max(0.1, interval)
        self._set_action_busy(True, self._t("status_action_iface"))
        iface_name = iface or self._l("авто", "auto")
        self._action_log(
            self._l(
                f"Запуск мониторинга интерфейса: {iface_name}",
                f"Starting interface monitor: {iface_name}",
            ),
            scope="IFACE",
            mirror_main=True,
        )
        self._action_log(
            self._l(
                f"Параметры: interval={interval:.2f} сек, samples=5",
                f"Params: interval={interval:.2f} sec, samples=5",
            ),
            level="DEBUG",
            scope="IFACE",
            mirror_main=True,
        )

        def run():
            samples = []
            for _ in range(5):
                samples.append(run_interface_monitor(iface, interval))
            return samples

        def done(result, error):
            try:
                if error:
                    self._action_log(
                        self._l(
                            f"Мониторинг интерфейса завершился ошибкой: {error}",
                            f"Interface monitor failed: {error}",
                        ),
                        level="ERROR",
                        scope="IFACE",
                        mirror_main=True,
                    )
                    messagebox.showerror(
                        self._t("msg_error_title"),
                        self._t("msg_monitor_failed_fmt", error=error),
                    )
                    return
                if not result:
                    self._action_log(
                        self._l("Нет данных от мониторинга интерфейса", "No interface monitor data"),
                        level="WARN",
                        scope="IFACE",
                        mirror_main=True,
                    )
                    return
                last = result[-1]
                series = [r.bytes_sent_per_sec + r.bytes_recv_per_sec for r in result]
                elapsed = time.time() - started_at
                self._action_log(
                    self._l(
                        f"Мониторинг интерфейса завершён за {elapsed:.2f} сек",
                        f"Interface monitor completed in {elapsed:.2f} sec",
                    ),
                    level="SUCCESS",
                    scope="IFACE",
                    mirror_main=True,
                )
                for idx, sample in enumerate(result, start=1):
                    self._action_log(
                        self._l(f"Сэмпл #{idx}", f"Sample #{idx}")
                        + "\n"
                        + render_interface_rate(
                            sample, speed_unit=self.traffic_speed_unit
                        ),
                        level="DEBUG",
                        scope="IFACE",
                        mirror_main=True,
                    )
                self._action_log(
                    render_interface_rate(last, speed_unit=self.traffic_speed_unit),
                    scope="IFACE",
                    mirror_main=True,
                )
                chart = sparkline(series)
                if chart:
                    self._action_log(
                        self._t("log_chart_fmt", chart=chart),
                        level="DEBUG",
                        scope="IFACE",
                        mirror_main=True,
                    )
            finally:
                self._set_action_busy(False)

        self._run_async(run, done)

    def on_iface_slice(self) -> None:
        if self.action_busy:
            return
        iface = self.iface_var.get().strip() or None
        if not iface:
            messagebox.showinfo(
                self._t("msg_no_interface_title"),
                self._t("msg_no_interface"),
            )
            return
        if not self._has_pcap_tool():
            messagebox.showwarning(
                self._t("msg_no_tool_title"),
                self._t("msg_no_tool_slice"),
            )
            return
        if not self._ensure_pcap_privileges():
            return
        self._clear_action_log()
        started_at = time.time()
        self._set_action_busy(True, self._t("status_action_slice"))
        try:
            count = int(self.iface_count_var.get().strip() or "200")
        except ValueError:
            count = 200
        try:
            duration = float(self.iface_duration_var.get().strip() or "5")
        except ValueError:
            duration = 5.0
        self._action_log(
            self._l(
                f"Запуск среза трафика интерфейса: {iface}",
                f"Starting interface traffic slice: {iface}",
            ),
            scope="SLICE",
            mirror_main=True,
        )
        self._action_log(
            self._l(
                f"Параметры: packets={count}, duration={duration:.2f} сек",
                f"Params: packets={count}, duration={duration:.2f} sec",
            ),
            level="DEBUG",
            scope="SLICE",
            mirror_main=True,
        )

        def run():
            return run_interface_traffic(iface, count=count, duration_sec=duration)

        def done(result, error):
            try:
                if error:
                    self._action_log(
                        self._l(
                            f"Срез трафика завершился ошибкой: {error}",
                            f"Traffic slice failed: {error}",
                        ),
                        level="ERROR",
                        scope="SLICE",
                        mirror_main=True,
                    )
                    messagebox.showerror(
                        self._t("msg_error_title"),
                        self._t("msg_slice_failed_fmt", error=error),
                    )
                    return
                elapsed = time.time() - started_at
                self._action_log(
                    self._l(
                        f"Срез трафика завершён за {elapsed:.2f} сек. Пакетов: {result.packets}",
                        f"Traffic slice completed in {elapsed:.2f} sec. Packets: {result.packets}",
                    ),
                    level="SUCCESS",
                    scope="SLICE",
                    mirror_main=True,
                )
                self._action_log(
                    render_interface_traffic_summary(
                        result, speed_unit=self.traffic_speed_unit
                    ),
                    scope="SLICE",
                    mirror_main=True,
                )
            finally:
                self._set_action_busy(False)

        self._run_async(run, done)

    def _pcap_attempt_error_label(self, code: str) -> str:
        normalized = (code or "").strip().lower()
        if not normalized:
            return "-"
        mapping = {
            "no_output": self._l("нет вывода", "no output"),
            "no_target_packets": self._l("цель не найдена", "target not matched"),
        }
        return mapping.get(normalized, normalized)

    def _render_pcap_attempts(self, summary) -> str:
        attempts = list(getattr(summary, "attempts", []) or [])
        if not attempts:
            return self._l("Попыток захвата нет.", "No capture attempts.")
        headers = [
            self._l("interface", "interface"),
            self._l("filter", "filter"),
            self._l("packets", "packets"),
            self._l("tool", "tool"),
            self._l("error", "error"),
        ]
        rows: List[List[str]] = []
        for attempt in attempts:
            rows.append(
                [
                    attempt.interface or "-",
                    attempt.filter_label or "-",
                    str(int(attempt.packets or 0)),
                    attempt.tool or "-",
                    self._pcap_attempt_error_label(attempt.error),
                ]
            )
        widths = [len(h) for h in headers]
        for row in rows:
            for idx, value in enumerate(row):
                widths[idx] = max(widths[idx], len(value))
        header_line = "  ".join(headers[idx].ljust(widths[idx]) for idx in range(len(headers)))
        separator = "  ".join("-" * widths[idx] for idx in range(len(headers)))
        body = [
            "  ".join(row[idx].ljust(widths[idx]) for idx in range(len(headers))) for row in rows
        ]
        return "\n".join(
            [self._l("Попытки захвата:", "Capture attempts:"), header_line, separator] + body
        )

    def _pcap_zero_diagnostic(self, summary) -> str:
        selected = (summary.selected_interface or self.pcap_iface_var.get() or "").strip()
        if not self._is_admin():
            return self._t("msg_pcap_diag_no_rights")
        iface_up = self._interface_is_up(selected)
        if selected and iface_up is False:
            return self._t("msg_pcap_diag_iface_down_fmt", iface=selected)
        return self._t("msg_pcap_diag_all_ifaces_zero")

    def on_pcap(self) -> None:
        if self.action_busy:
            return
        device = self._action_selected_device()
        if not device:
            messagebox.showinfo(
                self._t("msg_no_selection_title"),
                self._t("msg_no_selection_device"),
            )
            return
        self._clear_action_log()
        iface_raw = self.pcap_iface_var.get().strip()
        use_universal = self._is_universal_iface(iface_raw)
        iface = "" if use_universal else iface_raw
        if not iface and not use_universal:
            messagebox.showinfo(
                self._t("msg_no_interface_title"),
                self._t("msg_no_interface"),
            )
            return
        if not self._has_pcap_tool():
            messagebox.showwarning(
                self._t("msg_no_tool_title"),
                self._t("msg_no_tool_pcap"),
            )
            return
        self._update_pcap_status_line()
        if not self._ensure_pcap_privileges():
            return
        started_at = time.time()
        self._set_action_busy(True, self._t("status_action_pcap"))
        try:
            count = int(self.pcap_count_var.get().strip() or "20")
        except ValueError:
            count = 20
        try:
            duration = float(self.pcap_duration_var.get().strip() or "0")
        except ValueError:
            duration = 0.0
        duration = max(0.0, duration)
        target_name = device.device_name or device.hostname or device.ip
        self._action_log(
            self._l(
                f"Запуск PCAP для {target_name} ({device.ip})",
                f"Starting PCAP for {target_name} ({device.ip})",
            ),
            scope="PCAP",
            mirror_main=True,
        )
        self._action_log(
            self._l(
                f"Параметры: iface={iface_raw or '-'}, packets={count}, duration={duration:.2f} сек, MAC={device.mac or '-'}",
                f"Params: iface={iface_raw or '-'}, packets={count}, duration={duration:.2f} sec, MAC={device.mac or '-'}",
            ),
            level="DEBUG",
            scope="PCAP",
            mirror_main=True,
        )

        def run():
            mac = device.mac if device.mac else None
            return run_traffic_analysis(device.ip, iface, count, duration_sec=duration, mac=mac)

        def done(result, error):
            try:
                if error:
                    self._action_log(
                        self._l(
                            f"PCAP завершился ошибкой: {error}",
                            f"PCAP failed: {error}",
                        ),
                        level="ERROR",
                        scope="PCAP",
                        mirror_main=True,
                    )
                    messagebox.showerror(
                        self._t("msg_error_title"),
                        self._t("msg_pcap_failed_fmt", error=error),
                    )
                    return
                summary = result
                elapsed = time.time() - started_at
                self._action_log(
                    self._l(
                        f"PCAP завершён за {elapsed:.2f} сек. Пакетов: {summary.packets}",
                        f"PCAP completed in {elapsed:.2f} sec. Packets: {summary.packets}",
                    ),
                    level="SUCCESS",
                    scope="PCAP",
                    mirror_main=True,
                )
                self._action_log(
                    render_traffic_summary(summary, speed_unit=self.traffic_speed_unit),
                    scope="PCAP",
                    mirror_main=True,
                )
                self._action_log(
                    self._render_pcap_attempts(summary),
                    level="DEBUG",
                    scope="PCAP",
                    mirror_main=True,
                )
                selected_iface = (
                    summary.selected_interface or iface or iface_raw or self._t("iface_universal")
                ).strip()
                captured_iface = (summary.captured_interface or summary.interface or "").strip()
                if summary.packets > 0 and captured_iface:
                    if self._is_universal_iface(selected_iface):
                        self._action_log(
                            self._t(
                                "msg_pcap_diag_auto_iface_fmt",
                                captured=captured_iface,
                            ),
                            level="INFO",
                            scope="PCAP",
                            mirror_main=True,
                        )
                    elif captured_iface != selected_iface:
                        self._action_log(
                            self._t(
                                "msg_pcap_diag_switched_iface_fmt",
                                selected=selected_iface,
                                captured=captured_iface,
                            ),
                            level="WARN",
                            scope="PCAP",
                            mirror_main=True,
                        )
                if summary.packets == 0:
                    self._action_log(
                        self._pcap_zero_diagnostic(summary),
                        level="WARN",
                        scope="PCAP",
                        mirror_main=True,
                    )
            finally:
                self._set_action_busy(False)
                self._update_pcap_status_line()

        self._run_async(run, done)

    def _populate_devices(
        self, devices: List[Device], preserve_selection: bool = False
    ) -> None:
        prev_selection: List[str] = []
        prev_focus = ""
        if preserve_selection:
            try:
                prev_selection = list(self.tree.selection())
                prev_focus = str(self.tree.focus() or "")
            except Exception:
                prev_selection = []
                prev_focus = ""
        self.tree.delete(*self.tree.get_children())
        ordered = sort_devices_local_first(devices)
        self.state.devices = ordered
        whitelist, blacklist = self._access_lists()
        for idx, dev in enumerate(ordered, start=1):
            dtype_raw = (dev.device_type or "").strip().lower()
            if dtype_raw in {"", "-", "устройство", "device"}:
                dev.device_type = guess_device_type(dev)
            if not (dev.device_name or "").strip() or (dev.device_name or "").strip().lower() in {"device", "устройство"}:
                dev.device_name = guess_device_name(dev)
            prefix = self._device_list_prefix(dev, whitelist=whitelist, blacklist=blacklist)
            name = prefix + (dev.device_name or dev.hostname or dev.ip)
            dtype = dev.device_type or "-"
            vendor = dev.vendor or "-"
            local = self._t("label_local_yes") if dev.is_local else "-"
            self.tree.insert(
                "",
                tk.END,
                iid=dev.ip,
                values=(str(idx), dev.ip, name, dtype, vendor, local),
            )
        self._populate_action_devices(ordered)
        if ordered:
            restored = [ip for ip in prev_selection if self.tree.exists(ip)]
            if not restored:
                restored = [ordered[0].ip]
            focus_ip = prev_focus if prev_focus and self.tree.exists(prev_focus) else restored[0]
            try:
                self.tree.selection_set(restored)
                self.tree.focus(focus_ip)
            except Exception:
                pass
            self.on_select_device()
        else:
            self.selected_count_label.configure(
                text=self._t("label_selected_count_fmt", count=0)
            )
            self.selected_label.configure(text=self._t("label_select_device"))

    def _selected_device_single(self) -> Optional[Device]:
        devices = self._selected_devices()
        return devices[0] if devices else None

    def _selected_devices(self) -> List[Device]:
        selection = list(self.tree.selection())
        if not selection:
            return []
        selected_set = set(selection)
        return [dev for dev in self.state.devices if dev.ip in selected_set]

    def _action_selected_device(self) -> Optional[Device]:
        display = self.action_device_var.get().strip()
        ip = None
        if hasattr(self, "action_device_values"):
            ip = self.action_device_values.get(display)
        if ip:
            for dev in self.state.devices:
                if dev.ip == ip:
                    return dev
        return self._selected_device_single()

    def _sort_by(self, col: str) -> None:
        children = list(self.tree.get_children(""))
        if not children:
            return
        reverse = self.sort_state.get(col, False)
        self.sort_state[col] = not reverse
        self.current_sort_col = col
        self.current_sort_desc = reverse

        col_index = list(self.tree["columns"]).index(col)

        def key_func(item_id: str):
            values = self.tree.item(item_id, "values")
            value = values[col_index] if col_index < len(values) else ""
            if col == "idx":
                try:
                    return int(value)
                except ValueError:
                    return 0
            if col == "ip":
                try:
                    import ipaddress

                    return int(ipaddress.ip_address(value))
                except ValueError:
                    return 0
            if col == "local":
                return 1 if value == self._t("label_local_yes") else 0
            return str(value).lower()

        sorted_items = sorted(children, key=key_func, reverse=reverse)
        for idx, item_id in enumerate(sorted_items, start=1):
            values = list(self.tree.item(item_id, "values"))
            if values:
                values[0] = str(idx)
                self.tree.item(item_id, values=values)
            self.tree.move(item_id, "", "end")
        self._update_sort_headers()

    def _update_sort_headers(self) -> None:
        for col in self.tree["columns"]:
            label = self.header_labels.get(col, col)
            if col == "idx":
                text = label
            elif col == self.current_sort_col:
                arrow = "▼" if self.current_sort_desc else "▲"
                text = f"{label} {arrow}"
            else:
                text = f"{label} ↕"
            self.tree.heading(col, text=text)


def run_app() -> None:
    root = ctk.CTk()
    NetScopeGUI(root)
    root.mainloop()
