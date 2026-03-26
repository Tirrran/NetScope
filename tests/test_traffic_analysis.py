from __future__ import annotations

from types import SimpleNamespace
import unittest
from unittest.mock import patch

from netscope_core.monitoring import traffic


class TrafficAnalysisTests(unittest.TestCase):
    def test_filter_order_is_mac_ip_broad(self) -> None:
        calls = []

        def fake_capture(
            interface,
            count,
            bpf_filter,
            duration_sec,
            timeout_sec=None,
            fields_mode=True,
            fields=None,
        ):
            calls.append((interface, bpf_filter, tuple(fields or [])))
            if bpf_filter is None:
                line = "64\tTCP\t10.0.0.5\t192.168.1.9\t00:11:22:33:44:55\taa:bb:cc:dd:ee:ff"
                return line, "tshark"
            return None, "tshark"

        with (
            patch.object(traffic, "_candidate_interfaces", return_value=["en0"]),
            patch.object(traffic, "capture_packets", side_effect=fake_capture),
        ):
            summary = traffic.analyze_traffic(
                ip="192.168.1.9",
                interface="en0",
                count=5,
                duration_sec=0.5,
                mac="aa-bb-cc-dd-ee-ff",
            )

        self.assertEqual(summary.packets, 1)
        self.assertEqual(
            [item[1] for item in calls],
            [
                "ether host aa:bb:cc:dd:ee:ff",
                "host 192.168.1.9",
                None,
            ],
        )
        self.assertEqual([a.filter_label for a in summary.attempts], ["mac", "ip", "broad"])

    def test_broad_post_filter_works_for_ip_and_mac(self) -> None:
        by_ip = ["72\tUDP\t10.0.0.2\t192.168.1.77\t-\t-"]
        packets_ip, _, _ = traffic._summarize_target_lines(
            lines=by_ip,
            target_ip="192.168.1.77",
            target_mac="",
            broad_mode=True,
        )
        self.assertEqual(packets_ip, 1)

        by_mac = ["42\tARP\t\t\t11:22:33:44:55:66\tff:ff:ff:ff:ff:ff"]
        packets_mac, _, _ = traffic._summarize_target_lines(
            lines=by_mac,
            target_ip="192.168.1.77",
            target_mac="11-22-33-44-55-66",
            broad_mode=True,
        )
        self.assertEqual(packets_mac, 1)

    def test_candidate_interfaces_selected_first_without_duplicates(self) -> None:
        stats = {
            "en0": SimpleNamespace(isup=True),
            "lo0": SimpleNamespace(isup=True),
            "eth0": SimpleNamespace(isup=True),
            "vboxnet0": SimpleNamespace(isup=False),
        }
        with patch.object(traffic.psutil, "net_if_stats", return_value=stats):
            result = traffic._candidate_interfaces("eth0")
        self.assertEqual(result, ["eth0", "en0"])

    def test_attempts_are_recorded_for_success_with_interface_fallback(self) -> None:
        def fake_capture(
            interface,
            count,
            bpf_filter,
            duration_sec,
            timeout_sec=None,
            fields_mode=True,
            fields=None,
        ):
            if interface == "en5":
                return None, "tshark"
            if interface == "en0" and bpf_filter == "host 192.168.1.9":
                return "80\tTCP", "tshark"
            return None, "tshark"

        with (
            patch.object(traffic, "_candidate_interfaces", return_value=["en5", "en0"]),
            patch.object(traffic, "capture_packets", side_effect=fake_capture),
        ):
            summary = traffic.analyze_traffic(
                ip="192.168.1.9",
                interface="en5",
                count=10,
                duration_sec=1.0,
            )

        self.assertEqual(summary.packets, 1)
        self.assertEqual(summary.selected_interface, "en5")
        self.assertEqual(summary.captured_interface, "en0")
        self.assertEqual([a.interface for a in summary.attempts], ["en5", "en5", "en0"])
        self.assertEqual([a.filter_label for a in summary.attempts], ["ip", "broad", "ip"])

    def test_attempts_are_recorded_for_full_zero_series(self) -> None:
        with (
            patch.object(traffic, "_candidate_interfaces", return_value=["en0", "en1"]),
            patch.object(traffic, "capture_packets", return_value=(None, "tshark")),
        ):
            summary = traffic.analyze_traffic(
                ip="192.168.1.9",
                interface="en0",
                count=10,
                duration_sec=1.0,
            )

        self.assertEqual(summary.packets, 0)
        self.assertEqual(summary.selected_interface, "en0")
        self.assertEqual(summary.captured_interface, "")
        self.assertEqual(len(summary.attempts), 4)
        self.assertEqual(
            [(a.interface, a.filter_label) for a in summary.attempts],
            [
                ("en0", "ip"),
                ("en0", "broad"),
                ("en1", "ip"),
                ("en1", "broad"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
