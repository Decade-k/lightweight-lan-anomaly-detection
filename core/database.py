import json
import ipaddress
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable

from config.settings import DB_PATH, ONLINE_TIMEOUT


class Database:
    """Small SQLite helper used by the Flask prototype."""

    def __init__(self, db_path: Path | str = DB_PATH):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT UNIQUE NOT NULL,
                    mac TEXT,
                    hostname TEXT,
                    vendor TEXT,
                    is_authorized INTEGER DEFAULT 0,
                    is_gateway INTEGER DEFAULT 0,
                    is_local INTEGER DEFAULT 0,
                    discovery_type TEXT DEFAULT 'passive',
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    note TEXT
                );

                CREATE TABLE IF NOT EXISTS traffic_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    src_mac TEXT,
                    dst_mac TEXT,
                    protocol TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    packet_size INTEGER,
                    ttl INTEGER,
                    flags TEXT,
                    inter_arrival REAL,
                    connection_rate REAL,
                    flow_packet_count INTEGER,
                    flow_byte_count INTEGER,
                    raw_features TEXT
                );

                CREATE TABLE IF NOT EXISTS anomaly_alarms (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    protocol TEXT,
                    severity TEXT DEFAULT 'medium',
                    attack_type TEXT,
                    actor_ip TEXT,
                    actor_mac TEXT,
                    target_ip TEXT,
                    target_mac TEXT,
                    role TEXT,
                    message TEXT NOT NULL,
                    detection_type TEXT NOT NULL,
                    status TEXT DEFAULT 'unhandled',
                    evidence TEXT
                );

                CREATE TABLE IF NOT EXISTS model_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    traffic_log_id INTEGER,
                    src_ip TEXT,
                    dst_ip TEXT,
                    prediction INTEGER,
                    probability REAL,
                    model_version TEXT,
                    summary TEXT,
                    features TEXT,
                    FOREIGN KEY(traffic_log_id) REFERENCES traffic_logs(id)
                );

                CREATE TABLE IF NOT EXISTS system_config (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    description TEXT,
                    updated_at REAL NOT NULL
                );
                """
            )
            self._migrate_schema(conn)
            defaults = {
                "ml_probability_threshold": ("0.72", "Machine learning anomaly probability threshold"),
                "port_scan_window": ("10", "Port scan detection window in seconds"),
                "port_scan_threshold": ("8", "Distinct destination ports required to flag a scan"),
                "high_freq_window": ("5", "High-frequency traffic window in seconds"),
                "high_freq_threshold": ("80", "Packet count threshold for high-frequency traffic"),
                "online_timeout": (str(ONLINE_TIMEOUT), "Device online timeout in seconds"),
            }
            now = time.time()
            for key, (value, desc) in defaults.items():
                conn.execute(
                    """
                    INSERT OR IGNORE INTO system_config(key, value, description, updated_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (key, value, desc, now),
                )

    @staticmethod
    def _migrate_schema(conn: sqlite3.Connection) -> None:
        device_columns = {row[1] for row in conn.execute("PRAGMA table_info(devices)").fetchall()}
        for column, sql in {
            "is_gateway": "ALTER TABLE devices ADD COLUMN is_gateway INTEGER DEFAULT 0",
            "is_local": "ALTER TABLE devices ADD COLUMN is_local INTEGER DEFAULT 0",
            "discovery_type": "ALTER TABLE devices ADD COLUMN discovery_type TEXT DEFAULT 'passive'",
        }.items():
            if column not in device_columns:
                conn.execute(sql)

        alarm_columns = {row[1] for row in conn.execute("PRAGMA table_info(anomaly_alarms)").fetchall()}
        for column, sql in {
            "attack_type": "ALTER TABLE anomaly_alarms ADD COLUMN attack_type TEXT",
            "actor_ip": "ALTER TABLE anomaly_alarms ADD COLUMN actor_ip TEXT",
            "actor_mac": "ALTER TABLE anomaly_alarms ADD COLUMN actor_mac TEXT",
            "target_ip": "ALTER TABLE anomaly_alarms ADD COLUMN target_ip TEXT",
            "target_mac": "ALTER TABLE anomaly_alarms ADD COLUMN target_mac TEXT",
            "role": "ALTER TABLE anomaly_alarms ADD COLUMN role TEXT",
        }.items():
            if column not in alarm_columns:
                conn.execute(sql)

        model_columns = {row[1] for row in conn.execute("PRAGMA table_info(model_results)").fetchall()}
        if "summary" not in model_columns:
            conn.execute("ALTER TABLE model_results ADD COLUMN summary TEXT")

    def execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        with self.connect() as conn:
            cur = conn.execute(sql, tuple(params))
            return int(cur.lastrowid)

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _is_valid_ip(ip: Any) -> bool:
        if not ip:
            return False
        try:
            ip_obj = ipaddress.ip_address(str(ip))
        except ValueError:
            return False
        if ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified:
            return False
        if str(ip_obj) == "255.255.255.255":
            return False
        if isinstance(ip_obj, ipaddress.IPv4Address) and str(ip_obj).endswith(".255"):
            return False
        return True

    @staticmethod
    def _is_valid_mac(mac: Any) -> bool:
        if not mac:
            return False
        mac_text = str(mac).lower()
        if mac_text in {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "none"}:
            return False
        if mac_text.startswith("01:00:5e") or mac_text.startswith("33:33"):
            return False
        return True

    @classmethod
    def _is_valid_device(cls, ip: Any, mac: Any) -> bool:
        return bool(ip and mac and cls._is_valid_ip(ip) and cls._is_valid_mac(mac))

    @staticmethod
    def _risk_rank(level: str | None) -> int:
        return {"high": 3, "medium": 2, "low": 1}.get(str(level or "").lower(), 0)

    @staticmethod
    def _role_label_from_alarm(alarm: dict[str, Any] | None) -> str:
        if not alarm:
            return "普通设备"
        attack_type = str(alarm.get("attack_type") or "")
        role = str(alarm.get("role") or "")
        if attack_type == "unauthorized_access":
            return "未授权接入"
        if role == "victim":
            return "被扫描目标"
        if role == "attacker":
            return "攻击源"
        if role == "observer":
            return "观察项"
        return "普通设备"

    def upsert_device(self, features: dict[str, Any]) -> None:
        now = features.get("timestamp") or time.time()
        candidates = [(features.get("src_ip"), features.get("src_mac"))]
        with self.connect() as conn:
            for ip, mac in candidates:
                if not self._is_valid_device(ip, mac):
                    continue
                discovery_type = features.get("discovery_type", "passive")
                conn.execute(
                    """
                    INSERT INTO devices(ip, mac, discovery_type, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(ip) DO UPDATE SET
                        mac = COALESCE(excluded.mac, devices.mac),
                        discovery_type = COALESCE(excluded.discovery_type, devices.discovery_type),
                        last_seen = excluded.last_seen
                    """,
                    (ip, mac, discovery_type, now, now),
                )

    def get_device_by_ip(self, ip: str | None) -> dict[str, Any] | None:
        if not ip:
            return None
        rows = self.query(
            """
            SELECT id, ip, mac, hostname, vendor, is_authorized, is_gateway, is_local,
                   discovery_type, first_seen, last_seen, note
            FROM devices
            WHERE ip = ?
            LIMIT 1
            """,
            (ip,),
        )
        return rows[0] if rows else None

    def get_devices_with_status(
        self,
        limit: int = 100,
        online_timeout: int = ONLINE_TIMEOUT,
        include_all: bool = False,
    ) -> list[dict[str, Any]]:
        rows = self.query(
            """
            SELECT
                id, ip, mac, hostname, vendor, is_authorized, is_gateway, is_local,
                discovery_type, first_seen, last_seen, note,
                CASE
                    WHEN ? - last_seen <= ? THEN 'online'
                    WHEN last_seen > 0 THEN 'offline'
                    ELSE 'unknown'
                END AS status
            FROM devices
            ORDER BY last_seen DESC
            LIMIT ?
            """,
            (time.time(), online_timeout, limit),
        )

        actor_rows = self.query(
            """
            SELECT actor_ip, actor_mac, severity, attack_type, role, timestamp
            FROM anomaly_alarms
            WHERE role = 'attacker'
            ORDER BY timestamp DESC
            """
        )
        victim_rows = self.query(
            """
            SELECT target_ip, target_mac, 'low' AS severity, attack_type, 'victim' AS role, timestamp
            FROM anomaly_alarms
            WHERE target_ip IS NOT NULL
              AND attack_type IN ('port_scan', 'high_frequency', 'arp_scan', 'arp_flood', 'abnormal_connections')
            ORDER BY timestamp DESC
            """
        )
        unauthorized_rows = self.query(
            """
            SELECT actor_ip, actor_mac, severity, attack_type, role, timestamp
            FROM anomaly_alarms
            WHERE attack_type = 'unauthorized_access'
            ORDER BY timestamp DESC
            """
        )

        latest_actor_by_ip: dict[str, dict[str, Any]] = {}
        latest_actor_by_mac: dict[str, dict[str, Any]] = {}
        for row in actor_rows + unauthorized_rows:
            actor_ip = row.get("actor_ip")
            actor_mac = str(row.get("actor_mac") or "").lower()
            if actor_ip and actor_ip not in latest_actor_by_ip:
                latest_actor_by_ip[actor_ip] = row
            if actor_mac and actor_mac not in latest_actor_by_mac:
                latest_actor_by_mac[actor_mac] = row

        latest_victim_by_ip: dict[str, dict[str, Any]] = {}
        for row in victim_rows:
            target_ip = row.get("target_ip")
            if target_ip and target_ip not in latest_victim_by_ip:
                latest_victim_by_ip[target_ip] = row

        filtered_rows: list[dict[str, Any]] = []
        for row in rows:
            row["is_authorized"] = bool(row["is_authorized"])
            row["is_gateway"] = bool(row["is_gateway"])
            row["is_local"] = bool(row["is_local"])
            row["is_valid"] = self._is_valid_device(row["ip"], row["mac"])
            if not include_all and not row["is_valid"]:
                continue

            actor_alarm = latest_actor_by_ip.get(row["ip"])
            if actor_alarm is None:
                actor_alarm = latest_actor_by_mac.get(str(row["mac"] or "").lower())
            victim_alarm = latest_victim_by_ip.get(row["ip"])

            if actor_alarm:
                row["risk_level"] = actor_alarm.get("severity") or "low"
                row["role_label"] = self._role_label_from_alarm(actor_alarm)
                row["last_targeted_at"] = None
            elif victim_alarm:
                row["risk_level"] = "low"
                row["role_label"] = self._role_label_from_alarm(victim_alarm)
                row["last_targeted_at"] = victim_alarm.get("timestamp")
            elif not row["is_authorized"]:
                row["risk_level"] = "low"
                row["role_label"] = "未授权接入"
                row["last_targeted_at"] = None
            else:
                row["risk_level"] = "low"
                row["role_label"] = "普通设备"
                row["last_targeted_at"] = None

            filtered_rows.append(row)

        filtered_rows.sort(
            key=lambda item: (
                -self._risk_rank(item.get("risk_level")),
                0 if item.get("role_label") == "攻击源" else 1,
                0 if item.get("status") == "online" else 1,
                -(item.get("last_seen") or 0),
            )
        )
        return filtered_rows

    def get_device_stats(self, online_timeout: int = ONLINE_TIMEOUT) -> dict[str, int]:
        devices = self.get_devices_with_status(limit=10000, online_timeout=online_timeout, include_all=False)
        return {
            "online_count": sum(1 for device in devices if device["status"] == "online"),
            "offline_count": sum(1 for device in devices if device["status"] == "offline"),
            "authorized_count": sum(1 for device in devices if device["is_authorized"]),
            "unauthorized_count": sum(1 for device in devices if not device["is_authorized"]),
            "abnormal_count": sum(1 for device in devices if self._risk_rank(device.get("risk_level")) >= 2),
            "high_risk_count": sum(1 for device in devices if self._risk_rank(device.get("risk_level")) >= 3),
        }

    def update_device_authorization(self, device_id: int, is_authorized: bool) -> None:
        self.execute("UPDATE devices SET is_authorized = ? WHERE id = ?", (1 if is_authorized else 0, device_id))

    def rename_device(self, device_id: int, hostname: str) -> None:
        self.execute("UPDATE devices SET hostname = ? WHERE id = ?", (hostname, device_id))

    def mark_device_trusted(self, device_id: int, is_trusted: bool = True) -> None:
        self.execute("UPDATE devices SET is_authorized = ? WHERE id = ?", (1 if is_trusted else 0, device_id))

    def mark_device_role(self, device_id: int, *, is_gateway: bool | None = None, is_local: bool | None = None) -> None:
        updates: list[str] = []
        params: list[Any] = []
        if is_gateway is not None:
            updates.append("is_gateway = ?")
            params.append(1 if is_gateway else 0)
            if is_gateway:
                updates.append("is_authorized = 1")
        if is_local is not None:
            updates.append("is_local = ?")
            params.append(1 if is_local else 0)
            if is_local:
                updates.append("is_authorized = 1")
        if not updates:
            return
        params.append(device_id)
        self.execute(f"UPDATE devices SET {', '.join(updates)} WHERE id = ?", params)

    def clear_table(self, table_name: str) -> None:
        allowed = {"traffic_logs", "anomaly_alarms", "devices", "model_results"}
        if table_name not in allowed:
            raise ValueError(f"unsupported table {table_name}")
        self.execute(f"DELETE FROM {table_name}")

    def cleanup_invalid_devices(self) -> int:
        rows = self.query("SELECT id, ip, mac FROM devices")
        removed = 0
        for row in rows:
            if not self._is_valid_device(row["ip"], row["mac"]):
                self.execute("DELETE FROM devices WHERE id = ?", (row["id"],))
                removed += 1
        return removed

    def add_traffic_log(self, features: dict[str, Any]) -> int:
        self.upsert_device(features)
        return self.execute(
            """
            INSERT INTO traffic_logs (
                timestamp, src_ip, dst_ip, src_mac, dst_mac, protocol,
                src_port, dst_port, packet_size, ttl, flags, inter_arrival,
                connection_rate, flow_packet_count, flow_byte_count, raw_features
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                features.get("timestamp", time.time()),
                features.get("src_ip"),
                features.get("dst_ip"),
                features.get("src_mac"),
                features.get("dst_mac"),
                features.get("protocol"),
                features.get("src_port"),
                features.get("dst_port"),
                features.get("packet_size"),
                features.get("ttl"),
                features.get("flags"),
                features.get("inter_arrival"),
                features.get("connection_rate"),
                features.get("flow_packet_count"),
                features.get("flow_byte_count"),
                json.dumps(features, ensure_ascii=False),
            ),
        )
