from __future__ import annotations

import unittest

from netscope_core.identification.device_type import guess_device_name, guess_device_type
from netscope_core.models import Device, PortInfo


class DeviceTypeTests(unittest.TestCase):
    def test_printer_by_port(self) -> None:
        device = Device(ip="192.168.1.10", open_ports=[PortInfo(port=9100, open=True)])
        self.assertEqual(guess_device_type(device), "принтер")

    def test_mobile_by_hostname(self) -> None:
        device = Device(ip="192.168.1.11", hostname="m2006c3mng-redmi9cnf")
        self.assertEqual(guess_device_type(device), "смартфон")

    def test_samsung_model_hostname_detected_as_smartphone(self) -> None:
        device = Device(ip="192.168.1.115", hostname="SM-A546E")
        self.assertEqual(guess_device_type(device), "смартфон")

    def test_switch_by_vendor_and_snmp(self) -> None:
        device = Device(
            ip="192.168.1.12",
            vendor="Cisco",
            open_ports=[PortInfo(port=161, open=True)],
        )
        self.assertEqual(guess_device_type(device), "коммутатор")

    def test_switch_by_vendor_without_ports(self) -> None:
        device = Device(ip="192.168.1.122", vendor="Arista Networks")
        self.assertEqual(guess_device_type(device), "коммутатор")

    def test_switch_model_hostname_detected(self) -> None:
        device = Device(ip="192.168.1.123", hostname="TL-SG108")
        self.assertEqual(guess_device_type(device), "коммутатор")

    def test_access_point_by_vendor(self) -> None:
        device = Device(
            ip="192.168.1.124",
            vendor="Ubiquiti Networks",
            open_ports=[PortInfo(port=443, open=True), PortInfo(port=10001, open=True)],
        )
        self.assertEqual(guess_device_type(device), "точка доступа")

    def test_ios_device_by_lockdown_port(self) -> None:
        device = Device(ip="192.168.1.125", open_ports=[PortInfo(port=62078, open=True)])
        self.assertEqual(guess_device_type(device), "смартфон")

    def test_tablet_by_sm_t_model(self) -> None:
        device = Device(ip="192.168.1.126", hostname="SM-T736B")
        self.assertEqual(guess_device_type(device), "планшет")

    def test_unknown_not_plain_device(self) -> None:
        device = Device(ip="192.168.1.13")
        self.assertNotEqual(guess_device_type(device), "устройство")

    def test_name_prefers_vendor_and_type_when_hostname_is_noise(self) -> None:
        device = Device(
            ip="192.168.1.14",
            hostname="f8a91c2d44ef",
            vendor="Xiaomi",
            device_type="смартфон",
        )
        self.assertEqual(guess_device_name(device), "Xiaomi смартфон")


if __name__ == "__main__":
    unittest.main()
