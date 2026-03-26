from __future__ import annotations

import os
import tempfile
import unittest

from netscope_core.models import Device
from netscope_core.reports import generate_report


class ReportsTests(unittest.TestCase):
    def test_generate_report_files(self) -> None:
        devices = [Device(ip="192.168.1.1", device_type="роутер", device_name="gateway")]
        with tempfile.TemporaryDirectory() as tmpdir:
            result = generate_report(
                devices=devices,
                changes={"new": ["192.168.1.1"], "removed": [], "mac_changed": [], "ports_changed": [], "type_changed": []},
                alerts=["Новое устройство: 192.168.1.1"],
                cidr="192.168.1.0/24",
                profile="fast",
                reason="manual",
                reports_dir=tmpdir,
                lang="ru",
            )
            self.assertTrue(os.path.exists(result["json"]))
            self.assertTrue(os.path.exists(result["txt"]))


if __name__ == "__main__":
    unittest.main()
