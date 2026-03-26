from __future__ import annotations

import unittest

from netscope_cli.render import render_traffic_summary
from netscope_core.models import TrafficSummary


class RenderTrafficSummaryTests(unittest.TestCase):
    def test_render_shows_selected_and_captured_interface_when_different(self) -> None:
        summary = TrafficSummary(
            ip="192.168.1.20",
            interface="en0",
            packets=5,
            bytes_total=1024,
            duration_sec=2.0,
            bytes_per_sec=512.0,
            protocols=[("TCP", 5)],
            tool="tshark",
            selected_interface="en5",
            captured_interface="en0",
        )

        text = render_traffic_summary(summary)
        self.assertIn("Выбранный интерфейс: en5", text)
        self.assertIn("Интерфейс захвата: en0", text)


if __name__ == "__main__":
    unittest.main()
