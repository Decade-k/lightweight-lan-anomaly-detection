import os
import tempfile
import time
import unittest
from pathlib import Path

from core.database import Database
from core.rules.rule_detector import RuleDetector


class ArpDetectionTest(unittest.TestCase):
    def test_normal_arp_request_and_response_do_not_trigger_spoofing(self):
        detector = RuleDetector()
        request = {
            "timestamp": time.time(),
            "protocol": "ARP",
            "arp_op": 1,
            "src_ip": "192.168.42.128",
            "dst_ip": "192.168.42.1",
            "src_mac": "00:11:22:33:44:55",
            "dst_mac": "00:00:00:00:00:00",
        }
        response = {
            "timestamp": time.time(),
            "protocol": "ARP",
            "arp_op": 2,
            "src_ip": "192.168.42.1",
            "dst_ip": "192.168.42.128",
            "src_mac": "66:77:88:99:aa:bb",
            "dst_mac": "00:11:22:33:44:55",
        }
        self.assertFalse(detector.detect(request)[0])
        self.assertFalse(detector.detect(response)[0])

    def test_same_ip_with_different_macs_triggers_arp_spoofing(self):
        detector = RuleDetector()
        first = {
            "timestamp": time.time(),
            "protocol": "ARP",
            "arp_op": 2,
            "src_ip": "192.168.42.1",
            "dst_ip": "192.168.42.128",
            "src_mac": "00:aa:00:aa:00:aa",
            "dst_mac": "00:11:22:33:44:55",
        }
        second = dict(first)
        second["src_mac"] = "de:ad:be:ef:00:01"
        self.assertFalse(detector.detect(first)[0])
        detected, message, severity, attack_type = detector.detect(second)
        self.assertTrue(detected)
        self.assertIn("ARP 欺骗", message)
        self.assertEqual(severity, "high")
        self.assertEqual(attack_type, "arp_spoof")

    def test_arp_scan_is_aggregated_with_cooldown(self):
        detector = RuleDetector()
        first_alarm = None
        for idx in range(1, 40):
            result = detector.detect(
                {
                    "timestamp": time.time(),
                    "protocol": "ARP",
                    "arp_op": 1,
                    "src_ip": "192.168.42.128",
                    "dst_ip": f"192.168.42.{idx}",
                    "src_mac": "00:11:22:33:44:55",
                    "dst_mac": "00:00:00:00:00:00",
                }
            )
            if result[0]:
                first_alarm = result
                break
        self.assertIsNotNone(first_alarm)
        self.assertIn("ARP 扫描", first_alarm[1])
        self.assertEqual(first_alarm[3], "arp_scan")

        duplicate_count = 0
        for idx in range(40, 60):
            duplicate_count += int(
                detector.detect(
                    {
                        "timestamp": time.time(),
                        "protocol": "ARP",
                        "arp_op": 1,
                        "src_ip": "192.168.42.128",
                        "dst_ip": f"192.168.42.{idx}",
                        "src_mac": "00:11:22:33:44:55",
                        "dst_mac": "00:00:00:00:00:00",
                    }
                )[0]
            )
        self.assertEqual(duplicate_count, 0)

    def test_arp_flood_is_aggregated(self):
        detector = RuleDetector()
        detected = False
        message = ""
        for idx in range(0, 110):
            detected, message, severity, attack_type = detector.detect(
                {
                    "timestamp": time.time(),
                    "protocol": "ARP",
                    "arp_op": 1,
                    "src_ip": "192.168.42.200",
                    "dst_ip": f"192.168.42.{(idx % 5) + 1}",
                    "src_mac": "02:00:00:00:00:01",
                    "dst_mac": "00:00:00:00:00:00",
                }
            )
            if detected:
                break
        self.assertTrue(detected)
        self.assertEqual(severity, "medium")
        self.assertEqual(attack_type, "arp_flood")
        self.assertIn("ARP 洪泛", message)

    def test_discovery_probe_is_suppressed_but_external_scan_is_not(self):
        detector = RuleDetector()
        detector.begin_discovery_suppression("192.168.42.1", "00:50:56:c0:00:08", seconds=5)
        for idx in range(1, 40):
            detected, _, _, _ = detector.detect(
                {
                    "timestamp": time.time(),
                    "protocol": "ARP",
                    "arp_op": 1,
                    "src_ip": "0.0.0.0",
                    "dst_ip": f"192.168.42.{idx}",
                    "src_mac": "00:50:56:c0:00:08",
                    "dst_mac": "00:00:00:00:00:00",
                }
            )
            self.assertFalse(detected)

        external_alarm = None
        for idx in range(1, 40):
            result = detector.detect(
                {
                    "timestamp": time.time(),
                    "protocol": "ARP",
                    "arp_op": 1,
                    "src_ip": "192.168.42.128",
                    "dst_ip": f"192.168.42.{idx}",
                    "src_mac": "aa:bb:cc:dd:ee:ff",
                    "dst_mac": "00:00:00:00:00:00",
                }
            )
            if result[0]:
                external_alarm = result
                break
        self.assertIsNotNone(external_alarm)
        self.assertEqual(external_alarm[3], "arp_scan")

    def test_broadcast_mac_is_not_saved_as_device(self):
        features = {
            "timestamp": time.time(),
            "protocol": "ARP",
            "arp_op": 1,
            "src_ip": "192.168.42.128",
            "dst_ip": "192.168.42.1",
            "src_mac": "00:11:22:33:44:55",
            "dst_mac": "00:00:00:00:00:00",
            "packet_size": 42,
        }

        fd, db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            db = Database(Path(db_path))
            db.add_traffic_log(features)
            devices = db.query("SELECT ip, mac FROM devices ORDER BY ip")
            del db
        finally:
            if os.path.exists(db_path):
                try:
                    os.remove(db_path)
                except PermissionError:
                    pass

        self.assertEqual(devices, [{"ip": "192.168.42.128", "mac": "00:11:22:33:44:55"}])


if __name__ == "__main__":
    unittest.main()
