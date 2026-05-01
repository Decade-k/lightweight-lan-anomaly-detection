from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

try:
    import psutil
except ImportError:  # pragma: no cover - runtime fallback for incomplete environments
    psutil = None

from scapy.all import conf, sniff


@dataclass
class InterfaceCandidate:
    name: str
    ip: str
    score: int
    reasons: list[str]
    description: str = ""
    mac: str | None = None
    netmask: str | None = None
    is_active: bool = False
    packet_count: int = 0
    selected_by: str = "auto"


def _is_excluded_ip(ip_text: str) -> tuple[bool, str]:
    if ip_text in {"127.0.0.1", "0.0.0.0"}:
        return True, "loopback-or-zero"
    if ip_text.startswith("169.254."):
        return True, "link-local"
    if ip_text.startswith("26."):
        return True, "vpn-range"
    if ip_text.startswith("198.18.") or ip_text.startswith("198.19."):
        return True, "benchmark-proxy-range"
    return False, ""


def _network_score(ip_text: str) -> tuple[int, str]:
    ip_obj = ipaddress.ip_address(ip_text)
    if ip_obj in ipaddress.ip_network("192.168.0.0/16"):
        return 45, "lan-192.168"
    if ip_obj in ipaddress.ip_network("172.16.0.0/12"):
        return 40, "lan-172.16-31"
    if ip_obj in ipaddress.ip_network("10.0.0.0/8"):
        return 20, "private-10"
    return 0, "other"


def _name_score(interface_name: str) -> tuple[int, list[str]]:
    text = interface_name.lower()
    score = 0
    reasons: list[str] = []

    if "vmware" in text or "vmnet" in text:
        score += 60
        reasons.append("vmware")
    if "ethernet" in text or text.startswith("eth"):
        score += 25
        reasons.append("ethernet")
    if "wi-fi" in text or "wifi" in text or "wlan" in text or "wireless" in text:
        score += 15
        reasons.append("wifi")
    if "vpn" in text or "radmin" in text or "tailscale" in text or "zerotier" in text or "tun" in text or "tap" in text:
        score -= 80
        reasons.append("vpn-like")

    return score, reasons


def enumerate_interfaces() -> tuple[list[dict[str, Any]], list[InterfaceCandidate]]:
    raw_interfaces: list[dict[str, Any]] = []
    candidates: list[InterfaceCandidate] = []

    if psutil is not None:
        import socket

        stats_map = psutil.net_if_stats()

        for name, addresses in psutil.net_if_addrs().items():
            ipv4_list: list[str] = []
            netmask_map: dict[str, str | None] = {}
            mac_addr: str | None = None
            for addr in addresses:
                if addr.family != socket.AF_INET:
                    continue
                ip_text = str(addr.address)
                ipv4_list.append(ip_text)
                netmask_map[ip_text] = str(addr.netmask) if addr.netmask else None
            for addr in addresses:
                if getattr(psutil, "AF_LINK", object()) == addr.family:
                    mac_addr = str(addr.address)
                    break
            is_active = bool(stats_map.get(name).isup) if name in stats_map else False
            description = name
            for ip_text in ipv4_list:
                _append_candidate(
                    candidates,
                    name,
                    ip_text,
                    description=description,
                    mac=mac_addr,
                    netmask=netmask_map.get(ip_text),
                    is_active=is_active,
                )
            raw_interfaces.append(
                {
                    "name": name,
                    "description": description,
                    "ipv4": ipv4_list,
                    "netmask": netmask_map,
                    "mac": mac_addr,
                    "is_active": is_active,
                }
            )
    else:
        for iface in conf.ifaces.values():
            name = getattr(iface, "name", None) or getattr(iface, "network_name", None) or str(iface)
            ip_text = getattr(iface, "ip", None) or ""
            mac_addr = getattr(iface, "mac", None)
            netmask = getattr(iface, "netmask", None)
            ipv4_list = [ip_text] if ip_text else []
            raw_interfaces.append(
                {
                    "name": name,
                    "description": name,
                    "ipv4": ipv4_list,
                    "netmask": {ip_text: netmask} if ip_text else {},
                    "mac": mac_addr,
                    "is_active": True,
                }
            )
            if ip_text:
                _append_candidate(
                    candidates,
                    name,
                    ip_text,
                    description=name,
                    mac=mac_addr,
                    netmask=netmask,
                    is_active=True,
                )

    candidates.sort(key=lambda item: (item.score, item.ip.startswith("192.168."), item.packet_count), reverse=True)
    return raw_interfaces, candidates


def _append_candidate(
    candidates: list[InterfaceCandidate],
    name: str,
    ip_text: str,
    description: str,
    mac: str | None,
    netmask: str | None,
    is_active: bool,
) -> None:
    excluded, _ = _is_excluded_ip(ip_text)
    if excluded:
        return

    network_points, network_reason = _network_score(ip_text)
    name_points, name_reasons = _name_score(name)
    score = network_points + name_points
    reasons = [network_reason, *name_reasons]
    candidates.append(
        InterfaceCandidate(
            name=name,
            ip=ip_text,
            description=description,
            mac=mac,
            netmask=netmask,
            is_active=is_active,
            score=score,
            reasons=[reason for reason in reasons if reason and reason != "other"],
        )
    )


def _match_candidate(candidates: list[InterfaceCandidate], interface_text: str | None) -> InterfaceCandidate | None:
    if not interface_text:
        return None
    needle = interface_text.strip().lower()
    for candidate in candidates:
        if candidate.name.lower() == needle or candidate.ip == interface_text:
            return candidate
    return None


def _probe_candidate_activity(candidates: list[InterfaceCandidate], probe_seconds: int) -> None:
    for candidate in candidates:
        try:
            packet_count = 0

            def count_packet(_: Any) -> None:
                nonlocal packet_count
                packet_count += 1

            sniff(iface=candidate.name, timeout=probe_seconds, store=False, prn=count_packet)
            candidate.packet_count = packet_count
        except Exception:
            candidate.packet_count = -1


def select_interface(
    configured_interface: str | None = None,
    requested_interface: str | None = None,
    probe_seconds: int = 0,
) -> tuple[list[dict[str, Any]], list[InterfaceCandidate], InterfaceCandidate | None]:
    raw_interfaces, candidates = enumerate_interfaces()

    if probe_seconds > 0 and candidates:
        _probe_candidate_activity(candidates[: min(len(candidates), 3)], probe_seconds)
        candidates.sort(key=lambda item: (item.packet_count, item.score, item.ip.startswith("192.168.")), reverse=True)

    requested = _match_candidate(candidates, requested_interface)
    if requested is not None:
        requested.selected_by = "manual"
        return raw_interfaces, candidates, requested

    configured = _match_candidate(candidates, configured_interface)
    if configured is not None:
        configured.selected_by = "config"
        return raw_interfaces, candidates, configured

    selected = candidates[0] if candidates else None
    if selected is not None:
        selected.selected_by = "auto"
    return raw_interfaces, candidates, selected
