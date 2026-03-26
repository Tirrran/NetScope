from __future__ import annotations

from typing import Dict, List
import json
import os
import platform
import subprocess
import urllib.parse
import urllib.request

from netscope_core.adapters.os_commands import find_executable


def default_notify_path() -> str:
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    return os.path.join(base, "data", "notify.json")


def load_notify_config(path: str | None = None) -> Dict[str, str]:
    path = path or default_notify_path()
    if not os.path.exists(path):
        return {
            "local_enabled": True,
            "telegram_enabled": False,
            "telegram_token": "",
            "telegram_chat_id": "",
        }
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {
        "local_enabled": True,
        "telegram_enabled": False,
        "telegram_token": "",
        "telegram_chat_id": "",
    }


def save_notify_config(config: Dict[str, str], path: str | None = None) -> None:
    path = path or default_notify_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2)


def _escape_osa(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _send_local(title: str, message: str) -> bool:
    system = platform.system().lower()
    try:
        if system == "darwin":
            notifier = find_executable("terminal-notifier")
            if notifier:
                result = subprocess.run(
                    [notifier, "-title", title, "-message", message],
                    check=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                return result.returncode == 0
            osa = f'display notification "{_escape_osa(message)}" with title "{_escape_osa(title)}"'
            result = subprocess.run(
                ["osascript", "-e", osa],
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            return result.returncode == 0
        if system == "linux":
            if find_executable("notify-send"):
                result = subprocess.run(
                    ["notify-send", title, message],
                    check=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                return result.returncode == 0
        if system == "windows":
            try:
                import ctypes

                ctypes.windll.user32.MessageBoxW(None, message, title, 0x40)
                return True
            except Exception:
                return False
    except Exception:
        return False
    return False


def _send_telegram(token: str, chat_id: str, message: str) -> bool:
    if not token or not chat_id:
        return False
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    data = urllib.parse.urlencode({"chat_id": chat_id, "text": message}).encode()
    try:
        with urllib.request.urlopen(url, data=data, timeout=5) as _:
            return True
    except Exception:
        return False


def _normalize_lang(lang: str) -> str:
    return "en" if str(lang or "").lower().startswith("en") else "ru"


def _messages(lang: str) -> dict:
    lang = _normalize_lang(lang)
    if lang == "en":
        return {
            "title_changes": "NetScope: network changes",
            "title_test": "NetScope: test notification",
            "test_message": "If you can see this, notifications work.",
            "local_error": "Failed to send local notification",
            "telegram_error": "Failed to send Telegram notification",
            "ports_added_fmt": "+ Ports {ip}: {ports}",
            "ports_removed_fmt": "- Ports {ip}: {ports}",
            "type_fmt": "~ Type {ip}: {old}->{new}",
        }
    return {
        "title_changes": "NetScope: изменения в сети",
        "title_test": "NetScope: тест уведомлений",
        "test_message": "Если вы это видите — уведомления работают.",
        "local_error": "Локальные уведомления не удалось отправить",
        "telegram_error": "Telegram уведомление не отправлено",
        "ports_added_fmt": "+ Порты {ip}: {ports}",
        "ports_removed_fmt": "- Порты {ip}: {ports}",
        "type_fmt": "~ Тип {ip}: {old}->{new}",
    }


def _format_changes(changes: dict, lang: str = "ru") -> str:
    msgs = _messages(lang)
    parts: List[str] = []
    for ip in changes.get("new", []):
        parts.append(f"+ {ip}")
    for ip in changes.get("removed", []):
        parts.append(f"- {ip}")
    for ip, old, new in changes.get("mac_changed", []):
        parts.append(f"~ MAC {ip} {old}->{new}")
    for ip, added, removed in changes.get("ports_changed", []):
        if added:
            parts.append(
                msgs["ports_added_fmt"].format(ip=ip, ports=",".join(map(str, added)))
            )
        if removed:
            parts.append(
                msgs["ports_removed_fmt"].format(ip=ip, ports=",".join(map(str, removed)))
            )
    for ip, old, new in changes.get("type_changed", []):
        parts.append(msgs["type_fmt"].format(ip=ip, old=old, new=new))
    return "\n".join(parts)


def notify_changes(
    config: Dict[str, str], changes: dict, lang: str = "ru"
) -> List[str]:
    message = _format_changes(changes, lang=lang)
    if not message:
        return []
    errors: List[str] = []
    msgs = _messages(lang)
    title = msgs["title_changes"]

    if config.get("local_enabled"):
        if not _send_local(title, message):
            errors.append(msgs["local_error"])
    if config.get("telegram_enabled"):
        token = str(config.get("telegram_token", ""))
        chat_id = str(config.get("telegram_chat_id", ""))
        if not _send_telegram(token, chat_id, message):
            errors.append(msgs["telegram_error"])
    return errors


def send_test_notification(config: Dict[str, str], lang: str = "ru") -> List[str]:
    msgs = _messages(lang)
    title = msgs["title_test"]
    message = msgs["test_message"]
    errors: List[str] = []

    if config.get("local_enabled"):
        if not _send_local(title, message):
            errors.append(msgs["local_error"])
    if config.get("telegram_enabled"):
        token = str(config.get("telegram_token", ""))
        chat_id = str(config.get("telegram_chat_id", ""))
        if not _send_telegram(token, chat_id, message):
            errors.append(msgs["telegram_error"])
    return errors


def send_message_notification(
    config: Dict[str, str],
    title: str,
    message: str,
    lang: str = "ru",
) -> List[str]:
    errors: List[str] = []
    msgs = _messages(lang)
    if config.get("local_enabled"):
        if not _send_local(title, message):
            errors.append(msgs["local_error"])
    if config.get("telegram_enabled"):
        token = str(config.get("telegram_token", ""))
        chat_id = str(config.get("telegram_chat_id", ""))
        if not _send_telegram(token, chat_id, message):
            errors.append(msgs["telegram_error"])
    return errors
