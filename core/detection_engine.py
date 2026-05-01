import json
import time
from collections import defaultdict
from typing import Any

from config.settings import ML_PROBABILITY_THRESHOLD, ML_WINDOW_SECONDS, UNAUTHORIZED_ALERT_DEDUPE_SECONDS
from core.database import Database
from core.ml.ml_model import FEATURE_COLUMNS, MLModel
from core.rules.rule_detector import RuleDetector


class DetectionEngine:
    def __init__(self, db: Database | None = None):
        self.db = db or Database()
        self.rule_detector = RuleDetector()
        self.ml_model = MLModel()
        self.ml_threshold = ML_PROBABILITY_THRESHOLD
        self.ml_window_seconds = ML_WINDOW_SECONDS
        self.unauthorized_alert_cache: dict[str, float] = {}
        self.ml_alarm_cache: dict[str, float] = {}
        self.window_aggregates: dict[tuple[str, str, int], dict[str, Any]] = {}
        self.window_predictions: dict[tuple[str, str, int], float] = {}
        self.src_ip_mac_history: dict[str, set[str]] = defaultdict(set)

    def detect_rule(self, features: dict[str, Any]) -> dict[str, Any]:
        detected, message, severity, attack_type = self.rule_detector.detect(features)
        if not detected:
            return {
                "is_attack": False,
                "message": "未发现异常",
                "detection_type": "normal",
                "attack_type": None,
                "severity": "low",
            }
        return {
            "is_attack": True,
            "message": message,
            "detection_type": "rule",
            "attack_type": attack_type,
            "severity": severity,
        }

    def _new_window(self, src_ip: str, dst_ip: str, window_start: int) -> dict[str, Any]:
        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "window_start": window_start,
            "packet_count": 0,
            "tcp_count": 0,
            "udp_count": 0,
            "arp_count": 0,
            "unique_dst_ports": set(),
            "unique_dst_ips": set(),
            "packet_size_sum": 0,
            "max_packet_size": 0,
            "connection_rate_max": 0.0,
            "arp_request_count": 0,
            "arp_reply_count": 0,
            "ip_mac_change_count": 0,
            "src_mac_set": set(),
        }

    def _window_key(self, features: dict[str, Any]) -> tuple[str, str, int]:
        src_ip = str(features.get("src_ip") or "-")
        dst_ip = str(features.get("dst_ip") or "-")
        timestamp = int(features.get("timestamp") or time.time())
        window_start = timestamp - (timestamp % self.ml_window_seconds)
        return src_ip, dst_ip, window_start

    def _update_ip_mac_history(self, features: dict[str, Any]) -> int:
        src_ip = str(features.get("src_ip") or "")
        src_mac = str(features.get("src_mac") or "").lower()
        if not src_ip or not src_mac:
            return 0
        mac_set = self.src_ip_mac_history[src_ip]
        mac_set.add(src_mac)
        return max(0, len(mac_set) - 1)

    def _update_window(self, features: dict[str, Any]) -> tuple[tuple[str, str, int], dict[str, Any]]:
        key = self._window_key(features)
        is_new = key not in self.window_aggregates
        window = self.window_aggregates.setdefault(key, self._new_window(*key))
        if is_new:
            print(f"[ML] window created {key[0]} -> {key[1]}")
        window["packet_count"] += 1

        protocol = str(features.get("protocol") or "")
        if protocol == "TCP":
            window["tcp_count"] += 1
        elif protocol == "UDP":
            window["udp_count"] += 1
        elif protocol == "ARP":
            window["arp_count"] += 1

        dst_port = features.get("dst_port")
        if dst_port:
            window["unique_dst_ports"].add(int(dst_port))
        dst_ip = features.get("dst_ip")
        if dst_ip:
            window["unique_dst_ips"].add(str(dst_ip))

        packet_size = int(features.get("packet_size") or 0)
        window["packet_size_sum"] += packet_size
        window["max_packet_size"] = max(window["max_packet_size"], packet_size)
        window["connection_rate_max"] = max(window["connection_rate_max"], float(features.get("connection_rate") or 0.0))

        if protocol == "ARP":
            arp_op = int(features.get("arp_op") or 0)
            if arp_op == 1:
                window["arp_request_count"] += 1
            elif arp_op == 2:
                window["arp_reply_count"] += 1

        src_mac = str(features.get("src_mac") or "").lower()
        if src_mac:
            window["src_mac_set"].add(src_mac)
        window["ip_mac_change_count"] = max(window["ip_mac_change_count"], self._update_ip_mac_history(features))
        return key, window

    @staticmethod
    def _is_valid_vector(vector: dict[str, Any]) -> bool:
        for name in FEATURE_COLUMNS:
            value = vector.get(name)
            if value is None:
                return False
            if isinstance(value, float) and (value != value):
                return False
        return True

    def _vectorize_window(self, window: dict[str, Any]) -> dict[str, Any]:
        packet_count = max(1, int(window["packet_count"]))
        return {
            "packet_count": packet_count,
            "tcp_count": int(window["tcp_count"]),
            "udp_count": int(window["udp_count"]),
            "arp_count": int(window["arp_count"]),
            "unique_dst_ports": len(window["unique_dst_ports"]),
            "unique_dst_ips": len(window["unique_dst_ips"]),
            "avg_packet_size": round(window["packet_size_sum"] / packet_count, 3),
            "max_packet_size": int(window["max_packet_size"]),
            "connection_rate": round(float(window["connection_rate_max"]), 3),
            "arp_request_count": int(window["arp_request_count"]),
            "arp_reply_count": int(window["arp_reply_count"]),
            "ip_mac_change_count": int(window["ip_mac_change_count"]),
        }

    def _summarize_window_features(self, vector: dict[str, Any]) -> str:
        weights = self.ml_model.metrics.get("feature_importances", {}) if self.ml_model.metrics else {}
        scored = []
        for name in FEATURE_COLUMNS:
            value = float(vector.get(name, 0) or 0)
            weight = float(weights.get(name, 0.01))
            scored.append((weight * max(value, 1.0), name, value))
        top_items = sorted(scored, reverse=True)[:3]
        return " / ".join(f"{name}={round(value, 3)}" for _, name, value in top_items if value > 0)

    def _persist_model_result(
        self,
        timestamp: float,
        traffic_log_id: int | None,
        src_ip: str,
        dst_ip: str,
        prediction: int,
        probability: float,
        vector: dict[str, Any],
    ) -> int:
        summary = self._summarize_window_features(vector)
        return self.db.execute(
            """
            INSERT INTO model_results (
                timestamp, traffic_log_id, src_ip, dst_ip, prediction,
                probability, model_version, summary, features
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                traffic_log_id,
                src_ip,
                dst_ip,
                prediction,
                probability,
                self.ml_model.model_version,
                summary,
                json.dumps(vector, ensure_ascii=False),
            ),
        )

    def _finalize_ready_windows(self, current_timestamp: float, traffic_log_id: int | None) -> list[dict[str, Any]]:
        if not self.ml_model.model_loaded:
            print("[ML] model not loaded, skip prediction")
            return []

        ready_cutoff = int(current_timestamp) - self.ml_window_seconds
        ready_keys = [key for key in self.window_aggregates if key[2] <= ready_cutoff]
        results: list[dict[str, Any]] = []
        for key in sorted(ready_keys, key=lambda item: item[2]):
            window = self.window_aggregates.pop(key)
            vector = self._vectorize_window(window)
            print(f"[ML] features: {window['src_ip']} -> {window['dst_ip']} {vector}")
            if not self._is_valid_vector(vector):
                print("[ML] invalid feature vector, skip prediction")
                continue
            prediction_payload = self.ml_model.predict(vector)
            if prediction_payload is None:
                print("[ML] model not loaded, skip prediction")
                continue

            prediction, probability, feature_vector = prediction_payload
            print(
                f"[ML] probability: {window['src_ip']} -> {window['dst_ip']} "
                f"prediction={prediction} probability={probability:.4f}"
            )

            model_result_id = self._persist_model_result(
                timestamp=key[2] + self.ml_window_seconds,
                traffic_log_id=traffic_log_id,
                src_ip=window["src_ip"],
                dst_ip=window["dst_ip"],
                prediction=prediction,
                probability=probability,
                vector=feature_vector,
            )
            print(f"[ML] saved result id={model_result_id}")
            summary = self._summarize_window_features(feature_vector)
            self.window_predictions[key] = probability
            results.append(
                {
                    "id": model_result_id,
                    "timestamp": key[2] + self.ml_window_seconds,
                    "src_ip": window["src_ip"],
                    "dst_ip": window["dst_ip"],
                    "prediction": prediction,
                    "probability": probability,
                    "model_version": self.ml_model.model_version,
                    "summary": summary,
                    "features": feature_vector,
                }
            )
        return results

    @staticmethod
    def _rule_actor_target(features: dict[str, Any], attack_type: str | None) -> tuple[str | None, str | None, str | None, str | None, str]:
        src_ip = features.get("src_ip")
        src_mac = features.get("src_mac")
        dst_ip = features.get("dst_ip")
        dst_mac = features.get("dst_mac")

        if attack_type in {"port_scan", "high_frequency", "arp_scan", "arp_flood"}:
            return src_ip, src_mac, dst_ip, dst_mac, "attacker"
        if attack_type == "arp_spoof":
            return None, src_mac, src_ip, None, "attacker"
        if attack_type == "abnormal_connections":
            return None, None, dst_ip, dst_mac, "victim"
        return src_ip, src_mac, dst_ip, dst_mac, "observer"

    def _build_rule_alarm(
        self,
        features: dict[str, Any],
        detection: dict[str, Any],
        traffic_log_id: int | None,
        source_device: dict[str, Any] | None,
    ) -> dict[str, Any]:
        actor_ip, actor_mac, target_ip, target_mac, role = self._rule_actor_target(features, detection.get("attack_type"))
        return {
            "timestamp": features["timestamp"],
            "src_ip": features.get("src_ip"),
            "dst_ip": features.get("dst_ip"),
            "src_mac": features.get("src_mac"),
            "dst_mac": features.get("dst_mac"),
            "protocol": features.get("protocol"),
            "severity": detection["severity"],
            "attack_type": detection.get("attack_type"),
            "actor_ip": actor_ip,
            "actor_mac": actor_mac,
            "target_ip": target_ip,
            "target_mac": target_mac,
            "role": role,
            "message": detection["message"],
            "detection_type": detection["detection_type"],
            "evidence": {
                "traffic_log_id": traffic_log_id,
                "features": features,
                "device": source_device,
            },
        }

    def _should_emit_ml_alarm(self, model_event: dict[str, Any]) -> bool:
        if float(model_event.get("probability") or 0.0) < 0.9:
            return False
        now = float(model_event.get("timestamp") or time.time())
        dedupe_key = f"ml_anomaly:{model_event.get('src_ip') or '-'}:{model_event.get('dst_ip') or '-'}"
        last_seen = self.ml_alarm_cache.get(dedupe_key, 0.0)
        if now - last_seen < 30:
            return False
        self.ml_alarm_cache[dedupe_key] = now
        return True

    def _build_ml_alarm(self, model_event: dict[str, Any]) -> dict[str, Any]:
        severity = "high" if model_event["probability"] >= 0.9 else "medium"
        return {
            "timestamp": model_event["timestamp"],
            "src_ip": model_event["src_ip"],
            "dst_ip": model_event["dst_ip"],
            "src_mac": None,
            "dst_mac": None,
            "protocol": "WINDOW",
            "severity": severity,
            "attack_type": "ml_anomaly",
            "actor_ip": model_event["src_ip"],
            "actor_mac": None,
            "target_ip": model_event["dst_ip"],
            "target_mac": None,
            "role": "attacker",
            "message": (
                f"随机森林检测到异常流量窗口，异常概率 {model_event['probability']:.2f}，"
                f"主要特征 {model_event['summary'] or '-'}"
            ),
            "detection_type": "ml",
            "evidence": {
                "model_result_id": model_event["id"],
                "features": model_event["features"],
            },
        }

    def _build_unauthorized_alarm(self, features: dict[str, Any], message: str, severity: str) -> dict[str, Any]:
        return {
            "timestamp": features["timestamp"],
            "src_ip": features.get("src_ip"),
            "dst_ip": features.get("dst_ip"),
            "src_mac": features.get("src_mac"),
            "dst_mac": features.get("dst_mac"),
            "protocol": features.get("protocol"),
            "severity": severity,
            "attack_type": "unauthorized_access",
            "actor_ip": features.get("src_ip"),
            "actor_mac": features.get("src_mac"),
            "target_ip": features.get("dst_ip"),
            "target_mac": features.get("dst_mac"),
            "role": "observer",
            "message": message,
            "detection_type": "rule",
            "evidence": {"features": features, "reason": "unauthorized-device"},
        }

    @staticmethod
    def _escalate_unauthorized_rule(attack_type: str | None, current_severity: str) -> str:
        if attack_type in {"port_scan", "arp_spoof", "arp_flood"}:
            return "high"
        if attack_type in {"arp_scan", "high_frequency", "ml_anomaly"} and current_severity == "low":
            return "medium"
        return current_severity

    def process_features(self, features: dict[str, Any], persist: bool = True) -> dict[str, Any]:
        if not features.get("timestamp"):
            features["timestamp"] = time.time()

        traffic_log_id = self.db.add_traffic_log(features) if persist else None
        rule_detection = self.detect_rule(features)
        self._update_window(features)
        ml_events = self._finalize_ready_windows(features["timestamp"], traffic_log_id) if persist else []

        source_device = self.db.get_device_by_ip(features.get("src_ip")) if persist else None
        unauthorized_source = bool(source_device) and not bool(source_device.get("is_authorized"))
        if unauthorized_source and rule_detection["is_attack"]:
            rule_detection["severity"] = self._escalate_unauthorized_rule(
                rule_detection.get("attack_type"),
                rule_detection["severity"],
            )

        alarm = None
        detection = rule_detection

        if rule_detection["is_attack"]:
            alarm = self._build_rule_alarm(features, rule_detection, traffic_log_id, source_device)
        elif ml_events:
            latest_event = ml_events[-1]
            is_anomaly = int(latest_event["prediction"]) == 1
            detection = {
                "is_attack": is_anomaly,
                "message": (
                    f"随机森林检测到异常流量窗口，异常概率 {latest_event['probability']:.2f}"
                    if is_anomaly
                    else f"随机森林预测为正常窗口，异常概率 {latest_event['probability']:.2f}"
                ),
                "detection_type": "ml",
                "attack_type": "ml_anomaly" if is_anomaly else None,
                "severity": "high" if latest_event["probability"] >= 0.9 else ("medium" if is_anomaly else "low"),
                "ml_prediction": latest_event["prediction"],
                "ml_probability": latest_event["probability"],
                "feature_vector": latest_event["features"],
            }
            if is_anomaly and self._should_emit_ml_alarm(latest_event):
                alarm = self._build_ml_alarm(latest_event)
        elif unauthorized_source:
            dedupe_key = f"{features.get('src_ip')}|{features.get('src_mac')}|unauthorized"
            now = features["timestamp"]
            last_seen = self.unauthorized_alert_cache.get(dedupe_key, 0.0)
            if now - last_seen >= UNAUTHORIZED_ALERT_DEDUPE_SECONDS:
                self.unauthorized_alert_cache[dedupe_key] = now
                alarm = self._build_unauthorized_alarm(
                    features,
                    f"未授权设备接入：{features.get('src_ip') or '-'} / {features.get('src_mac') or '-'}",
                    "low",
                )

        detection.setdefault("ml_prediction", None)
        detection.setdefault("ml_probability", None)
        detection.setdefault("feature_vector", None)

        return {
            "traffic_log_id": traffic_log_id,
            "detection": detection,
            "alarm": alarm,
            "model_events": ml_events,
        }

    def process_packet(self, packet: Any, capture=None) -> dict[str, Any] | None:
        if capture is None:
            from capture.packet_capture import PacketCapture

            capture = PacketCapture()
        features = capture.extract_features(packet)
        return self.process_features(features).get("alarm")

    def clear_caches(self) -> None:
        self.rule_detector.clear_all_state()
        self.unauthorized_alert_cache.clear()
        self.ml_alarm_cache.clear()
        self.window_aggregates.clear()
        self.window_predictions.clear()
        self.src_ip_mac_history.clear()
