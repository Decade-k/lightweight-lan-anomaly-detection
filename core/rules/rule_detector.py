import time
from collections import defaultdict, deque
from typing import Any

from config.settings import CAPTURE_GATEWAY_IP, DISCOVERY_SUPPRESS_EXTRA_SECONDS


class RuleDetector:
    """Rule engine for common LAN anomalies."""

    def __init__(self):
        self.arp_ip_mac_cache = defaultdict(deque)
        self.arp_mac_ip_cache = defaultdict(deque)
        self.arp_request_cache = defaultdict(deque)
        self.arp_packet_cache = defaultdict(deque)
        self.arp_reply_cache = defaultdict(deque)
        self.rule_dedupe_cache: dict[str, float] = {}
        self.suppressed_sources: dict[str, float] = {}
        self.port_scan_cache = defaultdict(lambda: {"ports": set(), "first_seen": 0.0, "last_seen": 0.0})
        self.high_freq_cache = defaultdict(deque)
        self.dst_conn_cache = defaultdict(deque)
        self.discovery_suppress_until = 0.0
        self.discovery_suppress_mac: str | None = None
        self.discovery_suppress_ip: str | None = None

        self.gateway_ip = CAPTURE_GATEWAY_IP
        self.arp_window = 60
        self.arp_scan_window = 10
        self.arp_scan_threshold = 30
        self.arp_flood_window = 10
        self.arp_flood_threshold = 100
        self.arp_response_window = 10
        self.arp_response_threshold = 15
        self.rule_cooldown_seconds = 30
        self.port_scan_window = 10
        self.port_scan_threshold = 8
        self.high_freq_window = 5
        self.high_freq_threshold = 80
        self.abnormal_conn_window = 10
        self.abnormal_conn_threshold = 120

    @staticmethod
    def _normalize_mac(mac: Any) -> str:
        return str(mac or "").lower()

    @staticmethod
    def _is_broadcast_or_zero_mac(mac: Any) -> bool:
        return RuleDetector._normalize_mac(mac) in {
            "",
            "ff:ff:ff:ff:ff:ff",
            "00:00:00:00:00:00",
            "none",
        }

    def _check_dedupe(self, key: str, cooldown: int | None = None) -> bool:
        now = time.time()
        last_seen = self.rule_dedupe_cache.get(key, 0.0)
        wait_seconds = cooldown or self.rule_cooldown_seconds
        if last_seen and now - last_seen < wait_seconds:
            return False
        self.rule_dedupe_cache[key] = now
        return True

    def suppress_source(self, src_ip: str | None, src_mac: str | None, seconds: int = 5) -> None:
        if not src_ip and not src_mac:
            return
        key = f"{src_ip or '-'}|{self._normalize_mac(src_mac) or '-'}"
        self.suppressed_sources[key] = time.time() + seconds

    def begin_discovery_suppression(self, local_ip: str | None, local_mac: str | None, seconds: int) -> float:
        self.discovery_suppress_ip = local_ip
        self.discovery_suppress_mac = self._normalize_mac(local_mac) or None
        self.discovery_suppress_until = time.time() + max(seconds, 0) + DISCOVERY_SUPPRESS_EXTRA_SECONDS
        print(
            "[rule] active discovery started: "
            f"ip={local_ip or '-'} mac={self.discovery_suppress_mac or '-'} "
            f"suppress_until={self.discovery_suppress_until:.3f}"
        )
        return self.discovery_suppress_until

    def end_discovery_suppression(self) -> None:
        print(f"[rule] active discovery finished: suppress_until={self.discovery_suppress_until:.3f}")

    def _is_self_discovery_probe(self, feat: dict[str, Any]) -> bool:
        if feat.get("protocol") != "ARP":
            return False
        if time.time() > self.discovery_suppress_until:
            return False
        src_mac = self._normalize_mac(feat.get("src_mac"))
        if not src_mac or src_mac != (self.discovery_suppress_mac or ""):
            return False
        src_ip = str(feat.get("src_ip") or "")
        if src_ip == "0.0.0.0":
            return True
        return bool(self.discovery_suppress_ip and src_ip == self.discovery_suppress_ip)

    def _is_suppressed(self, feat: dict[str, Any]) -> bool:
        if self._is_self_discovery_probe(feat):
            return True
        now = time.time()
        key = f"{feat.get('src_ip') or '-'}|{self._normalize_mac(feat.get('src_mac')) or '-'}"
        expiry = self.suppressed_sources.get(key, 0.0)
        if expiry > now:
            return True
        if expiry and expiry <= now:
            del self.suppressed_sources[key]
        return False

    @staticmethod
    def _build_arp_message(
        title: str,
        src_ip: str,
        src_mac: str,
        window_seconds: int,
        packet_count: int | None = None,
        target_count: int | None = None,
        extra: str | None = None,
    ) -> str:
        message = f"{title}：{src_ip} 在 {window_seconds} 秒内"
        details: list[str] = []
        if target_count is not None:
            details.append(f"请求 {target_count} 个局域网 IP")
        if packet_count is not None:
            details.append(f"共发送 {packet_count} 个 ARP 报文")
        if src_mac:
            details.append(f"源 MAC {src_mac}")
        if extra:
            details.append(extra)
        return f"{message}，" + "，".join(details) if details else message

    @staticmethod
    def _is_tcp_initiator(features: dict[str, Any]) -> bool:
        flags = str(features.get("flags") or "")
        if not flags:
            return True
        has_syn = "S" in flags
        has_ack = "A" in flags
        if has_syn and not has_ack:
            return True
        return False

    @classmethod
    def _is_request_like(cls, features: dict[str, Any]) -> bool:
        protocol = str(features.get("protocol") or "")
        if protocol == "ARP":
            return False
        if protocol == "TCP":
            return cls._is_tcp_initiator(features)
        return True

    def detect_arp_anomalies(self, feat: dict[str, Any]) -> tuple[bool, str | None, str, str | None]:
        if feat.get("protocol") != "ARP":
            return False, None, "low", None

        now = time.time()
        src_ip = feat.get("src_ip")
        dst_ip = feat.get("dst_ip")
        src_mac = self._normalize_mac(feat.get("src_mac"))
        dst_mac = self._normalize_mac(feat.get("dst_mac"))
        arp_op = int(feat.get("arp_op") or 0)

        if not src_ip or not src_mac or self._is_broadcast_or_zero_mac(src_mac):
            return False, None, "low", None

        ip_entries = self.arp_ip_mac_cache[src_ip]
        ip_entries.append((now, src_mac))
        while ip_entries and now - ip_entries[0][0] > self.arp_window:
            ip_entries.popleft()
        mac_set = {mac for _, mac in ip_entries}
        if len(mac_set) >= 2:
            dedupe_key = f"arp_spoof:{src_ip}:{src_mac}"
            if self._check_dedupe(dedupe_key):
                severity = "high" if self.gateway_ip and src_ip == self.gateway_ip else "high"
                mac_list = ", ".join(sorted(mac_set))
                return (
                    True,
                    f"疑似 ARP 欺骗：IP {src_ip} 的 MAC 在短时间内发生变化（{mac_list}）",
                    severity,
                    "arp_spoof",
                )

        mac_entries = self.arp_mac_ip_cache[src_mac]
        mac_entries.append((now, src_ip))
        while mac_entries and now - mac_entries[0][0] > self.arp_window:
            mac_entries.popleft()
        ip_set = {ip for _, ip in mac_entries}
        if len(ip_set) >= 2:
            dedupe_key = f"arp_spoof_mac:{src_mac}"
            if self._check_dedupe(dedupe_key):
                return (
                    True,
                    f"疑似 ARP 异常：MAC {src_mac} 在短时间内声明多个 IP（{len(ip_set)} 个）",
                    "high",
                    "arp_spoof",
                )

        flow_key = f"{src_ip}:{src_mac}"
        if arp_op == 1:
            request_q = self.arp_request_cache[flow_key]
            request_q.append((now, dst_ip))
            while request_q and now - request_q[0][0] > self.arp_scan_window:
                request_q.popleft()
            unique_targets = {target for _, target in request_q if target}
            if len(unique_targets) >= self.arp_scan_threshold:
                dedupe_key = f"arp_scan:{src_ip}:{src_mac}"
                if self._check_dedupe(dedupe_key):
                    return (
                        True,
                        self._build_arp_message(
                            "疑似 ARP 扫描",
                            src_ip,
                            src_mac,
                            self.arp_scan_window,
                            packet_count=len(request_q),
                            target_count=len(unique_targets),
                        ),
                        "medium",
                        "arp_scan",
                    )

        packet_q = self.arp_packet_cache[flow_key]
        packet_q.append((now, arp_op, dst_ip))
        while packet_q and now - packet_q[0][0] > self.arp_flood_window:
            packet_q.popleft()
        arp_total = len(packet_q)
        unique_targets = {target for _, _, target in packet_q if target}
        if arp_total >= self.arp_flood_threshold:
            dedupe_key = f"arp_flood:{src_ip}:{src_mac}"
            if self._check_dedupe(dedupe_key):
                return (
                    True,
                    self._build_arp_message(
                        "疑似 ARP 洪泛",
                        src_ip,
                        src_mac,
                        self.arp_flood_window,
                        packet_count=arp_total,
                        target_count=len(unique_targets),
                    ),
                    "medium",
                    "arp_flood",
                )

        if arp_op == 2:
            unsolicited = True
            pending_requests = self.arp_request_cache.get(f"{dst_ip}:{dst_mac}", deque())
            for ts, req_target in pending_requests:
                if now - ts <= self.arp_window and req_target == src_ip:
                    unsolicited = False
                    break

            reply_q = self.arp_reply_cache[flow_key]
            reply_q.append((now, dst_ip))
            while reply_q and now - reply_q[0][0] > self.arp_response_window:
                reply_q.popleft()
            if unsolicited and len(reply_q) >= self.arp_response_threshold:
                dedupe_key = f"arp_spoof_reply:{src_ip}:{src_mac}"
                if self._check_dedupe(dedupe_key):
                    return (
                        True,
                        self._build_arp_message(
                            "疑似 ARP 欺骗",
                            src_ip,
                            src_mac,
                            self.arp_response_window,
                            packet_count=len(reply_q),
                            extra="短时间内发送大量未请求的 ARP 响应",
                        ),
                        "high",
                        "arp_spoof",
                    )

        return False, None, "low", None

    def detect_port_scan(self, feat: dict[str, Any]) -> tuple[bool, str | None, str, str | None]:
        protocol = feat.get("protocol")
        if protocol not in {"TCP", "UDP"}:
            return False, None, "low", None
        if protocol == "TCP" and not self._is_tcp_initiator(feat):
            return False, None, "low", None

        src_ip = feat.get("src_ip")
        dst_ip = feat.get("dst_ip")
        dst_port = feat.get("dst_port")
        if not src_ip or not dst_ip or not dst_port:
            return False, None, "low", None

        key = (src_ip, dst_ip)
        cache = self.port_scan_cache[key]
        now = time.time()
        if not cache["first_seen"] or now - cache["first_seen"] > self.port_scan_window:
            cache["ports"].clear()
            cache["first_seen"] = now
        cache["ports"].add(int(dst_port))
        cache["last_seen"] = now

        if len(cache["ports"]) >= self.port_scan_threshold:
            dedupe_key = f"port_scan:{src_ip}:{dst_ip}"
            if self._check_dedupe(dedupe_key):
                return (
                    True,
                    f"疑似端口扫描：{src_ip} 在 {self.port_scan_window} 秒内访问 {dst_ip} 的 {len(cache['ports'])} 个端口。",
                    "high",
                    "port_scan",
                )
        return False, None, "low", None

    def detect_high_frequency(self, feat: dict[str, Any]) -> tuple[bool, str | None, str, str | None]:
        if not self._is_request_like(feat):
            return False, None, "low", None

        src_ip = feat.get("src_ip")
        dst_ip = feat.get("dst_ip")
        if not src_ip or not dst_ip:
            return False, None, "low", None

        now = time.time()
        key = (src_ip, dst_ip)
        queue = self.high_freq_cache[key]
        queue.append(now)
        while queue and now - queue[0] > self.high_freq_window:
            queue.popleft()

        if len(queue) >= self.high_freq_threshold:
            dedupe_key = f"high_frequency:{src_ip}:{dst_ip}"
            if self._check_dedupe(dedupe_key):
                return (
                    True,
                    f"短时间高频请求：{src_ip} 在 {self.high_freq_window} 秒内向 {dst_ip} 发送 {len(queue)} 个请求。",
                    "medium",
                    "high_frequency",
                )
        return False, None, "low", None

    def detect_abnormal_connections(self, feat: dict[str, Any]) -> tuple[bool, str | None, str, str | None]:
        dst_ip = feat.get("dst_ip")
        src_ip = feat.get("src_ip")
        if not dst_ip or not src_ip or not self._is_request_like(feat):
            return False, None, "low", None

        now = time.time()
        queue = self.dst_conn_cache[dst_ip]
        queue.append((now, src_ip))
        while queue and now - queue[0][0] > self.abnormal_conn_window:
            queue.popleft()

        unique_sources = {item[1] for item in queue}
        if len(queue) >= self.abnormal_conn_threshold and len(unique_sources) >= 8:
            dedupe_key = f"abnormal_connections:{dst_ip}"
            if self._check_dedupe(dedupe_key):
                return (
                    True,
                    (
                        f"异常连接激增：{dst_ip} 在 {self.abnormal_conn_window} 秒内收到 "
                        f"{len(queue)} 次连接尝试，来源 {len(unique_sources)} 个。"
                    ),
                    "high",
                    "abnormal_connections",
                )
        return False, None, "low", None

    def detect_syn_flood(self, feat: dict[str, Any]) -> tuple[bool, str | None, str, str | None]:
        if feat.get("protocol") == "TCP" and self._is_tcp_initiator(feat):
            return self.detect_abnormal_connections(feat)
        return False, None, "low", None

    def detect(self, feat: dict[str, Any]) -> tuple[bool, str | None, str, str | None]:
        self.clear_old_caches()
        if feat.get("suppress_rules") or self._is_suppressed(feat):
            return False, None, "low", None

        for rule in (
            self.detect_arp_anomalies,
            self.detect_port_scan,
            self.detect_syn_flood,
            self.detect_high_frequency,
            self.detect_abnormal_connections,
        ):
            detected, message, severity, attack_type = rule(feat)
            if detected:
                return True, message, severity, attack_type
        return False, None, "low", None

    def clear_old_caches(self, timeout: int = 30) -> None:
        now = time.time()

        for key, value in list(self.port_scan_cache.items()):
            if now - value["last_seen"] > timeout:
                del self.port_scan_cache[key]

        for key, queue in list(self.high_freq_cache.items()):
            while queue and now - queue[0] > self.high_freq_window:
                queue.popleft()
            if not queue:
                del self.high_freq_cache[key]

        for key, queue in list(self.dst_conn_cache.items()):
            while queue and now - queue[0][0] > self.abnormal_conn_window:
                queue.popleft()
            if not queue:
                del self.dst_conn_cache[key]

        for cache_map, window in (
            (self.arp_ip_mac_cache, self.arp_window),
            (self.arp_mac_ip_cache, self.arp_window),
            (self.arp_request_cache, self.arp_scan_window),
            (self.arp_packet_cache, self.arp_flood_window),
            (self.arp_reply_cache, self.arp_response_window),
        ):
            for key, queue in list(cache_map.items()):
                while queue and now - queue[0][0] > window:
                    queue.popleft()
                if not queue:
                    del cache_map[key]

        for key, ts in list(self.rule_dedupe_cache.items()):
            if now - ts > max(timeout, self.rule_cooldown_seconds):
                del self.rule_dedupe_cache[key]

        for key, expiry in list(self.suppressed_sources.items()):
            if expiry <= now:
                del self.suppressed_sources[key]

        if self.discovery_suppress_until and now > self.discovery_suppress_until:
            self.discovery_suppress_until = 0.0
            self.discovery_suppress_ip = None
            self.discovery_suppress_mac = None

    def clear_all_state(self) -> None:
        self.arp_ip_mac_cache.clear()
        self.arp_mac_ip_cache.clear()
        self.arp_request_cache.clear()
        self.arp_packet_cache.clear()
        self.arp_reply_cache.clear()
        self.rule_dedupe_cache.clear()
        self.suppressed_sources.clear()
        self.port_scan_cache.clear()
        self.high_freq_cache.clear()
        self.dst_conn_cache.clear()
        self.discovery_suppress_until = 0.0
        self.discovery_suppress_ip = None
        self.discovery_suppress_mac = None
