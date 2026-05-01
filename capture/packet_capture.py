import ipaddress
import threading
import time
from collections import defaultdict, deque
from typing import Any

from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, arping, sniff

from capture.interface_selector import InterfaceCandidate, select_interface
from config.settings import CAPTURE_BUFFER_SIZE, CAPTURE_FILTER, CAPTURE_GATEWAY_IP, CAPTURE_INTERFACE, CAPTURE_PROBE_SECONDS


class PacketCapture:
    """Capture packets and transform them into lightweight flow features."""

    def __init__(self, buffer_size: int = CAPTURE_BUFFER_SIZE):
        self.packet_buffer: deque[Any] = deque(maxlen=buffer_size)
        self.buffer_lock = threading.Lock()
        self.flow_stats = defaultdict(self._new_flow)
        self.ip_recent_times = defaultdict(lambda: deque(maxlen=500))
        self.last_packet_time: float | None = None
        self.stats_lock = threading.Lock()
        self.running = False
        self.capture_lock = threading.Lock()
        self.interface_inventory: list[dict[str, Any]] = []
        self.interface_candidates: list[InterfaceCandidate] = []
        self.selected_interface: InterfaceCandidate | None = None
        self.manual_interface: str | None = None
        self.gateway_ip: str | None = CAPTURE_GATEWAY_IP
        self.resolve_interface()

    @staticmethod
    def _new_flow() -> dict[str, float | int]:
        now = time.time()
        return {"count": 0, "bytes": 0, "first_seen": now, "last_seen": now}

    def resolve_interface(self, requested_interface: str | None = None) -> InterfaceCandidate | None:
        requested = requested_interface or self.manual_interface
        self.interface_inventory, self.interface_candidates, self.selected_interface = select_interface(
            configured_interface=CAPTURE_INTERFACE,
            requested_interface=requested,
            probe_seconds=CAPTURE_PROBE_SECONDS,
        )
        self._log_interface_selection()
        return self.selected_interface

    def _log_interface_selection(self) -> None:
        print("[capture] available interfaces:")
        for item in self.interface_inventory:
            ipv4_text = ", ".join(item["ipv4"]) if item["ipv4"] else "(no IPv4)"
            print(f"[capture] - {item['name']}: {ipv4_text}")

        print("[capture] candidate scores:")
        if not self.interface_candidates:
            print("[capture] - no valid capture candidates found")
        for candidate in self.interface_candidates:
            reason_text = ",".join(candidate.reasons) if candidate.reasons else "no-flags"
            probe_text = f", packets={candidate.packet_count}" if candidate.packet_count >= 0 else ""
            print(f"[capture] - {candidate.name} | {candidate.ip} | score={candidate.score}{probe_text} | {reason_text}")

        if self.selected_interface is None:
            print("[capture] selected interface: none")
        else:
            print(
                "[capture] selected interface: "
                f"{self.selected_interface.name} ({self.selected_interface.ip}) "
                f"[{self.selected_interface.selected_by}]"
            )

    def get_interface_info(self) -> dict[str, Any]:
        if self.selected_interface is None:
            return {
                "name": None,
                "description": None,
                "ip": None,
                "mac": None,
                "is_active": False,
                "score": None,
                "selected_by": "none",
                "gateway_ip": self.gateway_ip,
            }
        return {
            "name": self.selected_interface.name,
            "description": self.selected_interface.description,
            "ip": self.selected_interface.ip,
            "mac": self.selected_interface.mac,
            "netmask": self.selected_interface.netmask,
            "is_active": self.selected_interface.is_active,
            "score": self.selected_interface.score,
            "selected_by": self.selected_interface.selected_by,
            "gateway_ip": self.gateway_ip,
        }

    def get_interfaces(self) -> list[dict[str, Any]]:
        selected_name = self.selected_interface.name if self.selected_interface else None
        return [
            {
                "name": candidate.name,
                "description": candidate.description or candidate.name,
                "ip": candidate.ip,
                "mac": candidate.mac,
                "netmask": candidate.netmask,
                "is_active": candidate.is_active,
                "score": candidate.score,
                "is_selected": candidate.name == selected_name,
                "is_recommended": candidate.selected_by == "auto" and candidate.name == selected_name,
                "selected_by": candidate.selected_by,
            }
            for candidate in self.interface_candidates
        ]

    def set_manual_interface(self, interface_name: str | None) -> InterfaceCandidate | None:
        self.manual_interface = interface_name or None
        return self.resolve_interface()

    def start_capture(self, interface: str | None = None, filter_expr: str | None = None) -> None:
        with self.capture_lock:
            self.running = True
        selected = self.resolve_interface(requested_interface=interface)
        sniff_iface = selected.name if selected is not None else interface or CAPTURE_INTERFACE
        while self.running:
            sniff(
                iface=sniff_iface,
                filter=filter_expr or CAPTURE_FILTER,
                prn=self._packet_handler,
                store=False,
                timeout=1,
            )

    def stop_capture(self) -> None:
        with self.capture_lock:
            self.running = False

    def clear_runtime_state(self) -> None:
        with self.buffer_lock:
            self.packet_buffer.clear()
        with self.stats_lock:
            self.flow_stats.clear()
            self.ip_recent_times.clear()
        self.last_packet_time = None

    def _packet_handler(self, packet: Any) -> None:
        with self.buffer_lock:
            self.packet_buffer.append(packet)
        self._update_flow_stats(packet)

    def get_packets(self, max_packets: int = 100) -> list[Any]:
        with self.buffer_lock:
            packets = [self.packet_buffer.popleft() for _ in range(min(max_packets, len(self.packet_buffer)))]
        return packets

    def _flow_key(self, features: dict[str, Any]) -> tuple[Any, ...]:
        return (
            features.get("src_ip"),
            features.get("dst_ip"),
            features.get("protocol"),
            features.get("src_port"),
            features.get("dst_port"),
        )

    def _update_flow_stats(self, packet: Any) -> None:
        features = self.extract_basic_features(packet)
        if not features.get("src_ip") or not features.get("dst_ip"):
            return
        key = self._flow_key(features)
        now = features["timestamp"]
        with self.stats_lock:
            stat = self.flow_stats[key]
            stat["count"] += 1
            stat["bytes"] += features["packet_size"]
            stat["last_seen"] = now
            self.ip_recent_times[features["src_ip"]].append(now)

    def extract_basic_features(self, packet: Any) -> dict[str, Any]:
        features = {
            "timestamp": time.time(),
            "src_ip": None,
            "dst_ip": None,
            "src_port": None,
            "dst_port": None,
            "protocol": "OTHER",
            "arp_op": None,
            "arp_psrc": None,
            "arp_pdst": None,
            "arp_hwsrc": None,
            "arp_hwdst": None,
            "packet_size": len(packet),
            "ttl": 64,
            "flags": "",
            "src_mac": packet[Ether].src if Ether in packet else None,
            "dst_mac": packet[Ether].dst if Ether in packet else None,
        }
        if ARP in packet:
            features.update(
                {
                    "protocol": "ARP",
                    "arp_op": int(packet[ARP].op),
                    "arp_psrc": packet[ARP].psrc,
                    "arp_pdst": packet[ARP].pdst,
                    "arp_hwsrc": packet[ARP].hwsrc,
                    "arp_hwdst": packet[ARP].hwdst,
                    "src_ip": packet[ARP].psrc,
                    "dst_ip": packet[ARP].pdst,
                    "src_mac": packet[ARP].hwsrc or features["src_mac"],
                    "dst_mac": packet[ARP].hwdst or features["dst_mac"],
                }
            )
            return features
        if IP not in packet:
            return features
        features.update({"src_ip": packet[IP].src, "dst_ip": packet[IP].dst, "ttl": packet[IP].ttl})
        if TCP in packet:
            features.update(
                {
                    "protocol": "TCP",
                    "src_port": int(packet[TCP].sport),
                    "dst_port": int(packet[TCP].dport),
                    "flags": packet[TCP].flags.flagrepr(),
                }
            )
        elif UDP in packet:
            features.update(
                {
                    "protocol": "UDP",
                    "src_port": int(packet[UDP].sport),
                    "dst_port": int(packet[UDP].dport),
                }
            )
        elif ICMP in packet:
            features["protocol"] = "ICMP"
        else:
            features["protocol"] = str(packet[IP].proto)
        return features

    def extract_features(self, packet: Any) -> dict[str, Any]:
        features = self.extract_basic_features(packet)
        now = features["timestamp"]
        inter_arrival = 0.0 if self.last_packet_time is None else now - self.last_packet_time
        self.last_packet_time = now

        key = self._flow_key(features)
        with self.stats_lock:
            stat = self.flow_stats.get(key, self._new_flow())
            recent = self.ip_recent_times.get(features.get("src_ip"), deque())
            connection_rate = len([t for t in recent if now - t <= 10]) / 10.0

        features.update(
            {
                "inter_arrival": round(inter_arrival, 6),
                "connection_rate": round(connection_rate, 3),
                "flow_packet_count": int(stat.get("count", 0)),
                "flow_byte_count": int(stat.get("bytes", 0)),
            }
        )
        return features

    def get_flow_stats(self) -> dict[Any, Any]:
        with self.stats_lock:
            return dict(self.flow_stats)

    def clear_old_flows(self, timeout: int = 60) -> None:
        now = time.time()
        with self.stats_lock:
            for key, stat in list(self.flow_stats.items()):
                if now - stat["last_seen"] > timeout:
                    del self.flow_stats[key]

    def active_discovery(self, timeout: int = 2, suppress_detection: bool = False) -> list[dict[str, Any]]:
        selected = self.selected_interface or self.resolve_interface()
        if selected is None or not selected.ip:
            return []

        netmask = selected.netmask or "255.255.255.0"
        network = ipaddress.ip_network(f"{selected.ip}/{netmask}", strict=False)
        target = str(network)
        answered, _ = arping(target, iface=selected.name, timeout=timeout, verbose=0)
        results: list[dict[str, Any]] = []
        now = time.time()
        for _, response in answered:
            if ARP not in response:
                continue
            results.append(
                {
                    "timestamp": now,
                    "src_ip": response[ARP].psrc,
                    "src_mac": response[ARP].hwsrc,
                    "protocol": "ARP",
                    "arp_op": 2,
                    "arp_psrc": response[ARP].psrc,
                    "arp_pdst": selected.ip,
                    "arp_hwsrc": response[ARP].hwsrc,
                    "arp_hwdst": selected.mac,
                    "dst_ip": selected.ip,
                    "dst_mac": selected.mac,
                    "discovery_type": "active",
                    "suppress_rules": suppress_detection,
                }
            )
        return results
