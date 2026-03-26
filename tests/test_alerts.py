from __future__ import annotations

import unittest

from netscope_core.alerts import evaluate_alerts, parse_list_text
from netscope_core.models import Device, RiskFlag


class AlertsTests(unittest.TestCase):
    def test_parse_list_text(self) -> None:
        values = parse_list_text("192.168.1.1, aa:bb:cc:dd:ee:ff\nDevice")
        self.assertEqual(values, ["192.168.1.1", "aa:bb:cc:dd:ee:ff", "device"])

    def test_blacklist_and_unknown_alerts(self) -> None:
        devices = [
            Device(ip="192.168.1.2", device_type="", hostname="foo"),
            Device(ip="192.168.1.3", device_type="смартфон", hostname="android"),
        ]
        changes = {"new": ["192.168.1.2"], "removed": [], "mac_changed": [], "ports_changed": [], "type_changed": []}
        rules = {
            "enabled": True,
            "new": True,
            "removed": True,
            "mac_change": True,
            "ports_change": True,
            "type_change": True,
            "risk_ports": True,
            "unknown_device": True,
            "blacklist": True,
        }
        alerts = evaluate_alerts(
            devices=devices,
            changes=changes,
            rules=rules,
            whitelist=[],
            blacklist=["192.168.1.3"],
            lang="ru",
        )
        self.assertTrue(any("Неопределённое устройство" in line for line in alerts))
        self.assertTrue(any("BLACKLIST совпадение" in line for line in alerts))

    def test_risk_ports_alert(self) -> None:
        devices = [
            Device(
                ip="192.168.1.4",
                device_type="сервер",
                risk_flags=[RiskFlag(port=23, label="Telnet")],
            )
        ]
        alerts = evaluate_alerts(
            devices=devices,
            changes={"new": [], "removed": [], "mac_changed": [], "ports_changed": [], "type_changed": []},
            rules={"enabled": True, "risk_ports": True},
            whitelist=[],
            blacklist=[],
            lang="en",
        )
        self.assertTrue(any("Risk ports on 192.168.1.4: 23" in line for line in alerts))


if __name__ == "__main__":
    unittest.main()
