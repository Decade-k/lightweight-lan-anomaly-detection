import json
import time
from datetime import datetime
from typing import Any

from config.settings import ALARM_LOG_PATH
from core.database import Database


class AlarmManager:
    def __init__(self, db: Database | None = None):
        self.db = db or Database()

    def add_alarm(self, alarm_data: dict[str, Any]) -> int:
        alarm_id = self.db.execute(
            """
            INSERT INTO anomaly_alarms (
                timestamp, src_ip, dst_ip, protocol, severity,
                attack_type, actor_ip, actor_mac, target_ip, target_mac, role,
                message, detection_type, status, evidence
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alarm_data.get("timestamp", time.time()),
                alarm_data.get("src_ip"),
                alarm_data.get("dst_ip"),
                alarm_data.get("protocol"),
                alarm_data.get("severity", "medium"),
                alarm_data.get("attack_type"),
                alarm_data.get("actor_ip"),
                alarm_data.get("actor_mac"),
                alarm_data.get("target_ip"),
                alarm_data.get("target_mac"),
                alarm_data.get("role"),
                alarm_data["message"],
                alarm_data.get("detection_type", "rule"),
                alarm_data.get("status", "unhandled"),
                json.dumps(alarm_data.get("evidence", {}), ensure_ascii=False),
            ),
        )
        self._write_log(alarm_data)
        return alarm_id

    def get_alarms(self, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        return self.db.query(
            """
            SELECT id, timestamp, src_ip, dst_ip, protocol, severity,
                   attack_type, actor_ip, actor_mac, target_ip, target_mac, role,
                   message, detection_type, status, evidence
            FROM anomaly_alarms
            ORDER BY timestamp DESC
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        )

    def get_alarm_stats(self) -> dict[str, Any]:
        type_rows = self.db.query("SELECT detection_type, COUNT(*) AS count FROM anomaly_alarms GROUP BY detection_type")
        severity_rows = self.db.query("SELECT severity, COUNT(*) AS count FROM anomaly_alarms GROUP BY severity")
        status_rows = self.db.query("SELECT status, COUNT(*) AS count FROM anomaly_alarms GROUP BY status")
        attack_rows = self.db.query(
            """
            SELECT COALESCE(attack_type, '') AS attack_type, COUNT(*) AS count
            FROM anomaly_alarms
            GROUP BY COALESCE(attack_type, '')
            """
        )
        rule_stats: dict[str, int] = {}
        for row in attack_rows:
            category = self._classify_rule_category(row["attack_type"])
            rule_stats[category] = rule_stats.get(category, 0) + row["count"]
        return {
            "type_stats": {row["detection_type"]: row["count"] for row in type_rows},
            "rule_stats": rule_stats,
            "severity_stats": {row["severity"]: row["count"] for row in severity_rows},
            "status_stats": {row["status"]: row["count"] for row in status_rows},
        }

    @staticmethod
    def _classify_rule_category(attack_type: str | None) -> str:
        mapping = {
            "arp_spoof": "ARP 欺骗",
            "arp_scan": "ARP 扫描",
            "arp_flood": "ARP 洪泛",
            "port_scan": "端口扫描",
            "high_frequency": "高频请求",
            "abnormal_connections": "异常连接",
            "ml_anomaly": "ML 异常",
            "unauthorized_access": "未授权接入",
        }
        return mapping.get(str(attack_type or ""), "其他")

    def mark_alarm(self, alarm_id: int, status: str) -> None:
        self.db.execute("UPDATE anomaly_alarms SET status = ? WHERE id = ?", (status, alarm_id))

    def clear_old_alarms(self, days: int = 30) -> None:
        cutoff = time.time() - days * 24 * 3600
        self.db.execute("DELETE FROM anomaly_alarms WHERE timestamp < ?", (cutoff,))

    def clear_alarms(self) -> None:
        self.db.clear_table("anomaly_alarms")
        ALARM_LOG_PATH.parent.mkdir(exist_ok=True)
        ALARM_LOG_PATH.write_text("", encoding="utf-8")

    def _write_log(self, alarm_data: dict[str, Any]) -> None:
        ALARM_LOG_PATH.parent.mkdir(exist_ok=True)
        log_entry = dict(alarm_data)
        log_entry["time_text"] = datetime.fromtimestamp(
            alarm_data.get("timestamp", time.time())
        ).isoformat(timespec="seconds")
        with ALARM_LOG_PATH.open("a", encoding="utf-8") as file_obj:
            file_obj.write(json.dumps(log_entry, ensure_ascii=False) + "\n")
