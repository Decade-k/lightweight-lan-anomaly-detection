from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


NSL_KDD_COLUMNS = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
    "label",
    "difficulty",
]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Prepare a small NSL-KDD dataset mapped to the project feature space.")
    parser.add_argument("--train", required=True, help="Path to KDDTrain+_2.csv")
    parser.add_argument("--test", required=True, help="Path to KDDTest+_2.csv")
    parser.add_argument("--output", required=True, help="Path to output mapped CSV")
    parser.add_argument("--normal", type=int, default=3000, help="Maximum number of normal samples")
    parser.add_argument("--attack", type=int, default=3000, help="Maximum number of attack samples")
    return parser


def has_header(csv_path: Path) -> bool:
    first_line = csv_path.read_text(encoding="utf-8", errors="ignore").splitlines()[0]
    first_token = first_line.split(",")[0].strip().lower()
    return first_token == "duration"


def load_nsl_kdd(csv_path: Path) -> pd.DataFrame:
    if not csv_path.exists():
        raise FileNotFoundError(f"dataset not found: {csv_path}")
    if has_header(csv_path):
        data = pd.read_csv(csv_path)
    else:
        data = pd.read_csv(csv_path, header=None, names=NSL_KDD_COLUMNS)
    missing = [column for column in NSL_KDD_COLUMNS if column not in data.columns]
    if missing:
        raise ValueError(f"missing NSL-KDD columns: {', '.join(missing)}")
    return data


def map_label(value: object) -> int:
    text = str(value or "").strip().lower()
    return 0 if text in {"normal", "normal."} else 1


def map_features(data: pd.DataFrame) -> pd.DataFrame:
    mapped = pd.DataFrame()
    packet_count = pd.to_numeric(data["count"], errors="coerce").fillna(0) + pd.to_numeric(
        data["srv_count"], errors="coerce"
    ).fillna(0)
    mapped["packet_count"] = packet_count.clip(lower=1)

    protocol = data["protocol_type"].astype(str).str.lower()
    mapped["tcp_count"] = mapped["packet_count"].where(protocol == "tcp", 0)
    mapped["udp_count"] = mapped["packet_count"].where(protocol == "udp", 0)
    mapped["arp_count"] = 0
    mapped["unique_dst_ports"] = (
        pd.to_numeric(data["dst_host_srv_count"], errors="coerce")
        .fillna(pd.to_numeric(data["srv_count"], errors="coerce"))
        .fillna(0)
        .clip(lower=0)
    )
    mapped["unique_dst_ips"] = (
        pd.to_numeric(data["dst_host_count"], errors="coerce")
        .fillna(pd.to_numeric(data["count"], errors="coerce"))
        .fillna(0)
        .clip(lower=0)
    )
    src_bytes = pd.to_numeric(data["src_bytes"], errors="coerce").fillna(0)
    dst_bytes = pd.to_numeric(data["dst_bytes"], errors="coerce").fillna(0)
    mapped["avg_packet_size"] = ((src_bytes + dst_bytes) / mapped["packet_count"].clip(lower=1)).round(3)
    mapped["max_packet_size"] = pd.concat([src_bytes, dst_bytes], axis=1).max(axis=1)
    mapped["connection_rate"] = (
        pd.to_numeric(data["count"], errors="coerce")
        .fillna(pd.to_numeric(data["srv_count"], errors="coerce"))
        .fillna(0)
        .clip(lower=0)
    )
    mapped["arp_request_count"] = 0
    mapped["arp_reply_count"] = 0
    mapped["ip_mac_change_count"] = 0
    mapped["label"] = data["label"].map(map_label).astype(int)
    return mapped


def sample_dataset(data: pd.DataFrame, normal_limit: int, attack_limit: int) -> pd.DataFrame:
    normal_rows = data[data["label"] == 0]
    attack_rows = data[data["label"] == 1]
    sampled_normal = normal_rows.sample(n=min(len(normal_rows), normal_limit), random_state=42)
    sampled_attack = attack_rows.sample(n=min(len(attack_rows), attack_limit), random_state=42)
    combined = pd.concat([sampled_normal, sampled_attack], ignore_index=True)
    return combined.sample(frac=1.0, random_state=42).reset_index(drop=True)


def main() -> int:
    args = build_parser().parse_args()
    train_path = Path(args.train)
    test_path = Path(args.test)
    output_path = Path(args.output)

    train_df = load_nsl_kdd(train_path)
    test_df = load_nsl_kdd(test_path)
    merged = pd.concat([train_df, test_df], ignore_index=True)
    mapped = map_features(merged)
    sampled = sample_dataset(mapped, normal_limit=args.normal, attack_limit=args.attack)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    sampled.to_csv(output_path, index=False)

    print("prepared NSL-KDD mapped dataset")
    print(f"output_path: {output_path}")
    print(f"sample_count: {len(sampled)}")
    print(f"normal_count: {int((sampled['label'] == 0).sum())}")
    print(f"attack_count: {int((sampled['label'] == 1).sum())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
