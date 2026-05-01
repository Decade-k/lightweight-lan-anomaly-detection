import os
import tempfile
import time
import unittest
from pathlib import Path

from alarm.alarm_manager import AlarmManager
from core.database import Database
from core.detection_engine import DetectionEngine


def temp_db() -> tuple[Database, str]:
    fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return Database(Path(db_path)), db_path


class DeviceManagementTest(unittest.TestCase):
    def tearDown(self):
        for path in getattr(self, "_tmp_paths", []):
            if os.path.exists(path):
                try:
                    os.remove(path)
                except PermissionError:
                    pass

    def track_db(self) -> Database:
        db, path = temp_db()
        self._tmp_paths = getattr(self, "_tmp_paths", [])
        self._tmp_paths.append(path)
        return db

    def test_only_real_source_device_is_saved_for_ip_traffic(self):
        db = self.track_db()
        db.add_traffic_log(
            {
                "timestamp": time.time(),
                "src_ip": "192.168.42.128",
                "dst_ip": "192.168.42.1",
                "src_mac": "00:11:22:33:44:55",
                "dst_mac": "ff:ff:ff:ff:ff:ff",
                "protocol": "TCP",
                "dst_port": 80,
                "packet_size": 64,
            }
        )
        devices = db.query("SELECT ip, mac FROM devices ORDER BY ip")
        self.assertEqual(devices, [{"ip": "192.168.42.128", "mac": "00:11:22:33:44:55"}])

    def test_invalid_multicast_or_broadcast_addresses_are_ignored(self):
        db = self.track_db()
        db.add_traffic_log(
            {
                "timestamp": time.time(),
                "src_ip": "224.0.0.1",
                "dst_ip": "192.168.42.255",
                "src_mac": "01:00:5e:00:00:01",
                "dst_mac": "ff:ff:ff:ff:ff:ff",
                "protocol": "UDP",
                "packet_size": 90,
            }
        )
        self.assertEqual(db.query("SELECT ip, mac FROM devices"), [])

    def test_device_stats_track_online_and_authorization_counts(self):
        db = self.track_db()
        now = time.time()
        db.execute(
            """
            INSERT INTO devices(ip, mac, is_authorized, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("192.168.42.10", "00:11:22:33:44:55", 1, now - 30, now - 10),
        )
        db.execute(
            """
            INSERT INTO devices(ip, mac, is_authorized, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("192.168.42.20", "00:11:22:33:44:66", 0, now - 500, now - 300),
        )
        db.execute(
            """
            INSERT INTO anomaly_alarms(
                timestamp, src_ip, protocol, severity, attack_type,
                actor_ip, actor_mac, target_ip, target_mac, role,
                message, detection_type, status, evidence
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now - 5,
                "192.168.42.10",
                "ARP",
                "high",
                "arp_spoof",
                "192.168.42.10",
                "00:11:22:33:44:55",
                "192.168.42.1",
                None,
                "attacker",
                "疑似 ARP 欺骗",
                "rule",
                "unhandled",
                "{}",
            ),
        )
        stats = db.get_device_stats(online_timeout=120)
        self.assertEqual(stats["online_count"], 1)
        self.assertEqual(stats["offline_count"], 1)
        self.assertEqual(stats["authorized_count"], 1)
        self.assertEqual(stats["unauthorized_count"], 1)
        self.assertEqual(stats["high_risk_count"], 1)

    def test_mark_trusted_updates_authorization(self):
        db = self.track_db()
        now = time.time()
        db.execute(
            """
            INSERT INTO devices(ip, mac, is_authorized, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("192.168.42.30", "00:11:22:33:44:77", 0, now - 5, now - 1),
        )
        device = db.get_device_by_ip("192.168.42.30")
        db.mark_device_trusted(device["id"], True)
        updated = db.get_device_by_ip("192.168.42.30")
        self.assertEqual(updated["is_authorized"], 1)

    def test_unauthorized_device_generates_low_access_alarm(self):
        db = self.track_db()
        engine = DetectionEngine(db=db)
        result = engine.process_features(
            {
                "timestamp": time.time(),
                "src_ip": "192.168.42.128",
                "dst_ip": "192.168.42.1",
                "src_mac": "00:11:22:33:44:55",
                "dst_mac": "66:77:88:99:aa:bb",
                "protocol": "TCP",
                "dst_port": 80,
                "packet_size": 128,
                "flags": "S",
            },
            persist=True,
        )
        self.assertIsNotNone(result["alarm"])
        self.assertIn("未授权设备接入", result["alarm"]["message"])
        self.assertEqual(result["alarm"]["severity"], "low")
        self.assertEqual(result["alarm"]["attack_type"], "unauthorized_access")
        self.assertEqual(result["alarm"]["role"], "observer")

    def test_port_scan_marks_actor_high_and_target_low(self):
        db = self.track_db()
        alarm_manager = AlarmManager(db=db)
        engine = DetectionEngine(db=db)
        base_time = time.time()
        db.execute(
            """
            INSERT INTO devices(ip, mac, is_authorized, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("192.168.232.192", "66:77:88:99:aa:bb", 1, base_time - 30, base_time - 5),
        )

        for port in range(1, 10):
            result = engine.process_features(
                {
                    "timestamp": base_time + port * 0.1,
                    "src_ip": "192.168.42.128",
                    "dst_ip": "192.168.232.192",
                    "src_mac": "00:11:22:33:44:55",
                    "dst_mac": "66:77:88:99:aa:bb",
                    "protocol": "TCP",
                    "dst_port": port,
                    "packet_size": 72,
                    "flags": "S",
                },
                persist=True,
            )
            if result["alarm"] and result["alarm"]["attack_type"] == "port_scan":
                alarm_manager.add_alarm(result["alarm"])
                break

        devices = db.get_devices_with_status(limit=10, include_all=True)
        attacker = next(device for device in devices if device["ip"] == "192.168.42.128")
        victim = next(device for device in devices if device["ip"] == "192.168.232.192")

        self.assertEqual(attacker["risk_level"], "high")
        self.assertEqual(attacker["role_label"], "攻击源")
        self.assertEqual(victim["risk_level"], "low")
        self.assertEqual(victim["role_label"], "被扫描目标")

    def test_authorized_device_no_longer_generates_access_alarm(self):
        db = self.track_db()
        engine = DetectionEngine(db=db)
        engine.process_features(
            {
                "timestamp": time.time(),
                "src_ip": "192.168.42.128",
                "dst_ip": "192.168.42.1",
                "src_mac": "00:11:22:33:44:55",
                "dst_mac": "66:77:88:99:aa:bb",
                "protocol": "TCP",
                "dst_port": 80,
                "packet_size": 128,
                "flags": "S",
            },
            persist=True,
        )
        device = db.get_device_by_ip("192.168.42.128")
        db.update_device_authorization(device["id"], True)
        result = engine.process_features(
            {
                "timestamp": time.time() + 1,
                "src_ip": "192.168.42.128",
                "dst_ip": "192.168.42.1",
                "src_mac": "00:11:22:33:44:55",
                "dst_mac": "66:77:88:99:aa:bb",
                "protocol": "TCP",
                "dst_port": 80,
                "packet_size": 128,
                "flags": "S",
            },
            persist=True,
        )
        self.assertIsNone(result["alarm"])


if __name__ == "__main__":
    unittest.main()
