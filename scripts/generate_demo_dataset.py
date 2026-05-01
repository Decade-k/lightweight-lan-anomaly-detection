from __future__ import annotations

from pathlib import Path
import sys

import numpy as np
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from config.settings import DEFAULT_TRAIN_DATASET
from core.ml.ml_model import FEATURE_COLUMNS


def build_rows(rng: np.random.Generator, count: int, label: int, profile: str) -> list[dict[str, float | int]]:
    rows: list[dict[str, float | int]] = []
    for _ in range(count):
        if label == 0:
            row = {
                "packet_count": int(rng.integers(5, 40)),
                "tcp_count": int(rng.integers(1, 20)),
                "udp_count": int(rng.integers(0, 15)),
                "arp_count": int(rng.integers(0, 6)),
                "unique_dst_ports": int(rng.integers(1, 6)),
                "unique_dst_ips": int(rng.integers(1, 4)),
                "avg_packet_size": float(rng.uniform(80, 900)),
                "max_packet_size": int(rng.integers(120, 1500)),
                "connection_rate": float(rng.uniform(0.2, 4.5)),
                "arp_request_count": int(rng.integers(0, 4)),
                "arp_reply_count": int(rng.integers(0, 3)),
                "ip_mac_change_count": 0,
                "label": 0,
            }
        elif profile == "port_scan":
            row = {
                "packet_count": int(rng.integers(80, 220)),
                "tcp_count": int(rng.integers(60, 210)),
                "udp_count": int(rng.integers(0, 6)),
                "arp_count": int(rng.integers(0, 4)),
                "unique_dst_ports": int(rng.integers(40, 300)),
                "unique_dst_ips": int(rng.integers(1, 4)),
                "avg_packet_size": float(rng.uniform(70, 220)),
                "max_packet_size": int(rng.integers(90, 520)),
                "connection_rate": float(rng.uniform(12, 80)),
                "arp_request_count": int(rng.integers(0, 3)),
                "arp_reply_count": int(rng.integers(0, 2)),
                "ip_mac_change_count": 0,
                "label": 1,
            }
        elif profile == "arp_scan":
            row = {
                "packet_count": int(rng.integers(100, 260)),
                "tcp_count": int(rng.integers(0, 5)),
                "udp_count": int(rng.integers(0, 5)),
                "arp_count": int(rng.integers(60, 220)),
                "unique_dst_ports": int(rng.integers(0, 3)),
                "unique_dst_ips": int(rng.integers(20, 260)),
                "avg_packet_size": float(rng.uniform(42, 90)),
                "max_packet_size": int(rng.integers(60, 180)),
                "connection_rate": float(rng.uniform(8, 40)),
                "arp_request_count": int(rng.integers(40, 220)),
                "arp_reply_count": int(rng.integers(0, 12)),
                "ip_mac_change_count": int(rng.integers(0, 2)),
                "label": 1,
            }
        else:
            row = {
                "packet_count": int(rng.integers(20, 80)),
                "tcp_count": int(rng.integers(1, 15)),
                "udp_count": int(rng.integers(0, 10)),
                "arp_count": int(rng.integers(10, 60)),
                "unique_dst_ports": int(rng.integers(1, 8)),
                "unique_dst_ips": int(rng.integers(1, 12)),
                "avg_packet_size": float(rng.uniform(60, 500)),
                "max_packet_size": int(rng.integers(100, 1200)),
                "connection_rate": float(rng.uniform(2, 18)),
                "arp_request_count": int(rng.integers(2, 20)),
                "arp_reply_count": int(rng.integers(10, 40)),
                "ip_mac_change_count": int(rng.integers(1, 5)),
                "label": 1,
            }
        rows.append(row)
    return rows


def generate_dataset(output_path: Path = DEFAULT_TRAIN_DATASET) -> Path:
    rng = np.random.default_rng(42)
    rows = []
    rows.extend(build_rows(rng, 650, 0, "normal"))
    rows.extend(build_rows(rng, 180, 1, "port_scan"))
    rows.extend(build_rows(rng, 180, 1, "arp_scan"))
    rows.extend(build_rows(rng, 140, 1, "arp_spoof"))
    data = pd.DataFrame(rows, columns=FEATURE_COLUMNS + ["label"])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    data.to_csv(output_path, index=False)
    return output_path


if __name__ == "__main__":
    path = generate_dataset()
    print(f"demo dataset generated: {path}")
