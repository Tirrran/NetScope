from __future__ import annotations

from typing import Iterable, List
import re

from netscope_core.models import Device

VENDOR_NETWORK = {
    "cisco",
    "juniper",
    "arista",
    "mikrotik",
    "ubiquiti",
    "tp-link",
    "tp link",
    "huawei",
    "zte",
    "d-link",
    "d link",
    "netgear",
    "alcatel",
    "fortinet",
    "paloalto",
    "palo alto",
    "allied telesis",
}

VENDOR_SWITCH = {
    "cisco",
    "juniper",
    "arista",
    "allied telesis",
    "hpe",
    "procurve",
    "extreme",
    "ruijie",
    "zyxel",
    "netis",
}

VENDOR_PRINTER = {
    "hp",
    "hewlett",
    "canon",
    "epson",
    "brother",
    "xerox",
    "kyocera",
    "ricoh",
    "lexmark",
    "pantum",
}

VENDOR_MOBILE = {
    "apple",
    "samsung",
    "xiaomi",
    "redmi",
    "huawei",
    "honor",
    "oneplus",
    "oppo",
    "vivo",
    "google",
    "realme",
    "motorola",
    "sony",
    "nokia",
    "hmd",
    "tecno",
    "infinix",
}

VENDOR_COMPUTER = {
    "dell",
    "lenovo",
    "hp",
    "hewlett",
    "asus",
    "acer",
    "msi",
    "microsoft",
    "intel",
    "apple",
    "samsung",
}

VENDOR_CAMERA = {
    "hikvision",
    "dahua",
    "axis",
    "foscam",
    "reolink",
    "imou",
    "ezviz",
}

VENDOR_MEDIA = {
    "roku",
    "chromecast",
    "google",
    "yandex",
    "sony",
    "lg",
    "philips",
    "tcl",
    "hisense",
    "xiaomi",
}

VENDOR_AP = {
    "ubiquiti",
    "unifi",
    "tp-link",
    "tp link",
    "mikrotik",
    "cambium",
    "aruba",
    "ruckus",
}

VENDOR_IOT = {
    "tuya",
    "espressif",
    "sonoff",
    "shelly",
    "aqara",
    "yeelight",
    "hue",
    "broadlink",
    "meross",
    "switchbot",
}

VENDOR_CONSOLE = {
    "nintendo",
    "playstation",
    "sony interactive",
    "microsoft xbox",
    "xbox",
    "valve",
}

ROUTER_PATTERNS = [
    r"(?:^|[-_.])gw(?:$|[-_.])",
    r"(?:^|[-_.])gateway(?:$|[-_.])",
    r"(?:^|[-_.])rtr(?:$|[-_.])",
    r"(?:^|[-_.])router(?:$|[-_.])",
    r"(?:^|[-_.])mikrotik(?:$|[-_.])",
    r"(?:^|[-_.])openwrt(?:$|[-_.])",
]

SWITCH_PATTERNS = [
    r"(?:^|[-_.])sw(?:\d+)?(?:$|[-_.])",
    r"(?:^|[-_.])switch(?:$|[-_.])",
    r"(?:^|[-_.])tl[-_]?sg\d+(?:$|[-_.])",
    r"(?:^|[-_.])dgs[-_]?\d+(?:$|[-_.])",
    r"(?:^|[-_.])gs\d{2,4}(?:$|[-_.])",
    r"(?:^|[-_.])ws[-_]?c\d+(?:$|[-_.])",
    r"(?:^|[-_.])unifi[-_ ]?switch(?:$|[-_.])",
    r"(?:^|[-_.])core(?:$|[-_.])",
    r"(?:^|[-_.])dist(?:$|[-_.])",
    r"(?:^|[-_.])access(?:$|[-_.])",
    r"(?:^|[-_.])agg(?:$|[-_.])",
]

AP_PATTERNS = [
    r"(?:^|[-_.])ap(?:\d+)?(?:$|[-_.])",
    r"(?:^|[-_.])uap(?:$|[-_.])",
    r"(?:^|[-_.])unifi[-_ ]?ap(?:$|[-_.])",
    r"(?:^|[-_.])airmax(?:$|[-_.])",
    r"(?:^|[-_.])wlan(?:$|[-_.])",
    r"(?:^|[-_.])wifi(?:$|[-_.])",
    r"(?:^|[-_.])hotspot(?:$|[-_.])",
]

MOBILE_PATTERNS = [
    r"iphone",
    r"ipad",
    r"ipod",
    r"ios",
    r"android",
    r"galaxy",
    r"sm-[a-z0-9]+",
    r"pixel",
    r"oneplus",
    r"redmi",
    r"xiaomi",
    r"huawei",
    r"honor",
    r"samsung",
    r"oppo",
    r"vivo",
    r"realme",
    r"motorola",
    r"nokia",
    r"tecno",
    r"infinix",
    r"\ba\d{2,3}\b",
    r"\bm\d{2,3}\b",
    r"\bpoco\b",
    r"\bmi[-_ ]?\d+\b",
    r"\bredmi[-_ ]?note\b",
    r"\bandroid-[0-9a-f]+\b",
]

TABLET_PATTERNS = [
    r"ipad",
    r"tablet",
    r"(?:^|[-_. ])tab(?:$|[-_. 0-9])",
    r"pad",
    r"sm-t[0-9a-z]+",
    r"galaxy[-_ ]?tab",
    r"mi[-_ ]?pad",
]

MEDIA_PATTERNS = [
    r"tv",
    r"chromecast",
    r"roku",
    r"apple[-_ ]?tv",
    r"yandex[-_ ]?station",
    r"mi[-_ ]?box",
    r"bravia",
    r"webos",
    r"tizen",
    r"android[-_ ]?tv",
]

NAS_PATTERNS = [
    r"nas",
    r"synology",
    r"qnap",
    r"truenas",
]

PRINTER_PATTERNS = [
    r"printer",
    r"print",
    r"laserjet",
    r"deskjet",
]

CAMERA_PATTERNS = [
    r"camera",
    r"(?:^|[-_.])cam(?:$|[-_.0-9])",
    r"ipcam",
    r"hik",
    r"dahua",
]

IOT_PATTERNS = [
    r"iot",
    r"smart[-_ ]?plug",
    r"smart[-_ ]?bulb",
    r"sensor",
    r"switchbot",
    r"aqara",
    r"yeelight",
    r"sonoff",
    r"shelly",
    r"vacuum",
    r"robot",
]

CONSOLE_PATTERNS = [
    r"playstation",
    r"ps[345]",
    r"xbox",
    r"nintendo",
    r"switch(?:$|[-_.])",
    r"steam[-_ ]?deck",
]

COMPUTER_PATTERNS = [
    r"macbook",
    r"imac",
    r"thinkpad",
    r"laptop",
    r"notebook",
    r"surface",
    r"desktop",
    r"(?:^|[-_.])pc(?:$|[-_.])",
]


def _norm(value: str) -> str:
    return (value or "").strip().lower()


def _contains_any(haystack: str, needles: Iterable[str]) -> bool:
    return any(needle in haystack for needle in needles)


def _match_patterns(value: str, patterns: List[str]) -> bool:
    if not value:
        return False
    return any(re.search(pattern, value) for pattern in patterns)


def _mobile_vendor_name(vendor: str, hostname: str) -> str:
    v = _norm(vendor)
    h = _norm(hostname)
    mapping = [
        ("apple", "Apple"),
        ("samsung", "Samsung"),
        ("xiaomi", "Xiaomi"),
        ("redmi", "Xiaomi"),
        ("oneplus", "OnePlus"),
        ("oppo", "OPPO"),
        ("vivo", "Vivo"),
        ("realme", "realme"),
        ("google", "Google"),
        ("pixel", "Google"),
        ("huawei", "Huawei"),
        ("honor", "Honor"),
        ("motorola", "Motorola"),
        ("sony", "Sony"),
        ("nokia", "Nokia"),
        ("hmd", "Nokia"),
        ("tecno", "TECNO"),
        ("infinix", "Infinix"),
    ]
    for key, name in mapping:
        if key in v or key in h:
            return name
    return ""


def _mobile_platform(os_name: str, hostname: str) -> str:
    o = _norm(os_name)
    h = _norm(hostname)
    if "android" in o or "android" in h:
        return "Android"
    if "iphone" in h or "ios" in o or "ipad" in h:
        return "iOS"
    return ""


def _is_unhelpful_hostname(hostname: str, ip: str) -> bool:
    value = _norm(hostname)
    if not value or value == _norm(ip):
        return True
    if value in {"localhost", "unknown", "device"}:
        return True
    if len(value) >= 12 and re.fullmatch(r"[a-z0-9-]+", value):
        alpha = sum(ch.isalpha() for ch in value)
        digit = sum(ch.isdigit() for ch in value)
        if digit >= alpha:
            return True
    return False


def _has_ports(port_set: set[int], ports: Iterable[int]) -> bool:
    return bool(port_set.intersection(set(ports)))


def _is_locally_administered_mac(mac: str) -> bool:
    raw = re.sub(r"[^0-9a-fA-F]", "", mac or "")
    if len(raw) < 2:
        return False
    try:
        first_octet = int(raw[:2], 16)
    except ValueError:
        return False
    return bool(first_octet & 0x02)


def _management_only_ports(port_set: set[int]) -> bool:
    if not port_set:
        return False
    management = {22, 23, 80, 443, 8080, 8443, 161, 162, 8291, 10001}
    endpoint = {
        25,
        53,
        67,
        68,
        110,
        139,
        143,
        445,
        515,
        548,
        554,
        631,
        1900,
        2049,
        3306,
        3389,
        37777,
        5432,
        6379,
        9100,
    }
    if port_set.intersection(endpoint):
        return False
    return port_set.issubset(management)


def guess_device_type(device: Device, nmap_type: str | None = None) -> str:
    vendor = _norm(device.vendor)
    hostname = _norm(device.hostname)
    roles = set(device.roles)
    os_name = _norm(device.os_name)
    nmap_type = _norm(nmap_type or "")
    port_set = {port.port for port in device.open_ports}

    if nmap_type:
        if "router" in nmap_type:
            return "роутер"
        if "switch" in nmap_type:
            return "коммутатор"
        if "printer" in nmap_type:
            return "принтер"
        if "wap" in nmap_type or "wireless" in nmap_type:
            return "точка доступа"
        if "camera" in nmap_type:
            return "камера"
        if "voip" in nmap_type:
            return "ip-телефон"
        if "storage" in nmap_type or "nas" in nmap_type:
            return "nas/хранилище"
        if "general purpose" in nmap_type:
            return "компьютер"

    if device.is_gateway:
        return "роутер"

    if _match_patterns(hostname, ROUTER_PATTERNS):
        return "роутер"
    if _match_patterns(hostname, SWITCH_PATTERNS):
        return "коммутатор"
    if _match_patterns(hostname, AP_PATTERNS):
        return "точка доступа"
    if _match_patterns(hostname, PRINTER_PATTERNS):
        return "принтер"
    if _match_patterns(hostname, CAMERA_PATTERNS):
        return "камера"
    if _match_patterns(hostname, NAS_PATTERNS):
        return "nas/хранилище"
    if _match_patterns(hostname, CONSOLE_PATTERNS):
        return "игровая консоль"
    if _match_patterns(hostname, IOT_PATTERNS):
        return "устройство умного дома"
    if _match_patterns(hostname, MEDIA_PATTERNS):
        return "медиаприставка/тв"
    if _match_patterns(hostname, COMPUTER_PATTERNS):
        return "компьютер"

    if _has_ports(port_set, {9100, 515, 631}):
        return "принтер"
    if _has_ports(port_set, {554, 8554, 37777}):
        return "камера"
    if _has_ports(port_set, {2049, 111}) or ("smb" in roles and "web" in roles):
        return "nas/хранилище"
    if _has_ports(port_set, {8008, 8009, 7000, 7001}) and _has_ports(port_set, {80, 443}):
        return "медиаприставка/тв"
    if _has_ports(port_set, {62078}):
        if _match_patterns(hostname, TABLET_PATTERNS) or "ipad" in hostname:
            return "планшет"
        return "смартфон"
    if _has_ports(port_set, {53, 67, 68}) and _has_ports(port_set, {80, 443}):
        return "роутер"
    if _management_only_ports(port_set):
        if _has_ports(port_set, {161, 162}) or _contains_any(vendor, VENDOR_SWITCH):
            return "коммутатор"
        if _match_patterns(hostname, AP_PATTERNS) or _contains_any(vendor, VENDOR_AP):
            return "точка доступа"
        if _contains_any(vendor, VENDOR_NETWORK):
            return "сетевое устройство"
    if _has_ports(port_set, {161, 162}) and not _has_ports(port_set, {445, 3389, 5900}):
        if _contains_any(vendor, VENDOR_NETWORK):
            return "коммутатор"
        return "сетевое устройство"
    if _has_ports(port_set, {445, 139, 3389, 5900, 548}):
        return "компьютер"

    if _contains_any(vendor, VENDOR_PRINTER):
        return "принтер"
    if _contains_any(vendor, VENDOR_CAMERA):
        return "камера"
    if _contains_any(vendor, VENDOR_CONSOLE):
        return "игровая консоль"
    if _contains_any(vendor, VENDOR_IOT):
        return "устройство умного дома"

    if _contains_any(vendor, VENDOR_MOBILE) or _match_patterns(hostname, MOBILE_PATTERNS):
        if _match_patterns(hostname, TABLET_PATTERNS):
            return "планшет"
        if "ipad" in hostname:
            return "планшет"
        if "iphone" in hostname:
            return "смартфон"
        if _has_ports(port_set, {22, 23, 161}) and not _has_ports(port_set, {443, 80}):
            return "сетевое устройство"
        return "смартфон"

    if _contains_any(vendor, VENDOR_NETWORK):
        if _match_patterns(hostname, AP_PATTERNS) or _contains_any(vendor, VENDOR_AP):
            return "точка доступа"
        if _has_ports(port_set, {22, 23, 161}):
            return "коммутатор"
        if _contains_any(vendor, VENDOR_SWITCH):
            return "коммутатор"
        if _has_ports(port_set, {53, 67, 68}):
            return "роутер"
        return "сетевое устройство"
    if _contains_any(vendor, VENDOR_MEDIA):
        return "медиаприставка/тв"

    if "windows" in os_name:
        return "windows-компьютер"
    if "linux" in os_name or "ubuntu" in os_name or "debian" in os_name:
        return "linux-компьютер"
    if "darwin" in os_name or "macos" in os_name or "mac os" in os_name:
        return "mac-компьютер"
    if "ios" in os_name:
        if _match_patterns(hostname, TABLET_PATTERNS) or "ipad" in hostname:
            return "планшет"
        return "смартфон"
    if "android" in os_name:
        if _match_patterns(hostname, TABLET_PATTERNS):
            return "планшет"
        return "смартфон"

    if _contains_any(vendor, VENDOR_COMPUTER):
        return "компьютер"

    if "printer" in roles:
        return "принтер"
    if "dns" in roles and "web" in roles:
        return "роутер"
    if _management_only_ports(port_set):
        return "сетевое устройство"
    if "web" in roles or any(role.startswith("db:") for role in roles):
        return "сервер"

    if not port_set:
        if _match_patterns(hostname, TABLET_PATTERNS):
            return "планшет"
        if _match_patterns(hostname, CONSOLE_PATTERNS):
            return "игровая консоль"
        if _match_patterns(hostname, IOT_PATTERNS) or _contains_any(vendor, VENDOR_IOT):
            return "устройство умного дома"
        if _match_patterns(hostname, MOBILE_PATTERNS):
            return "смартфон"
        if _is_locally_administered_mac(device.mac):
            return "мобильное устройство"
        return "клиентское устройство"

    if device.is_local:
        return "локальный компьютер"

    return "неизвестное устройство"


def guess_device_name(device: Device) -> str:
    hostname = device.hostname or ""
    if hostname and not _is_unhelpful_hostname(hostname, device.ip):
        return hostname

    dtype = _norm(device.device_type)
    if dtype in {"смартфон", "планшет"}:
        vendor = _mobile_vendor_name(device.vendor, device.hostname)
        platform = _mobile_platform(device.os_name, device.hostname)
        if vendor and platform:
            return f"{vendor} {platform}"
        if vendor:
            return f"{vendor} {device.device_type}"
        if platform:
            return f"{platform} {device.device_type}"

    if device.vendor and device.device_type:
        return f"{device.vendor} {device.device_type}"
    if device.vendor:
        return device.vendor
    if device.device_type:
        return device.device_type
    if device.os_name:
        return device.os_name.split(",")[0]
    return device.ip
