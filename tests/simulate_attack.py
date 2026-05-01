import argparse
import random
import time
from urllib import request
import json


API = "http://127.0.0.1:5000/api/traffic"


def post_feature(feature):
    data = json.dumps(feature).encode("utf-8")
    req = request.Request(API, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with request.urlopen(req, timeout=3) as resp:
        return json.loads(resp.read().decode("utf-8"))


def base_feature(src_ip="192.168.1.20", dst_ip="192.168.1.10", protocol="TCP"):
    return {
        "timestamp": time.time(),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_mac": "00:11:22:33:44:55",
        "dst_mac": "66:77:88:99:aa:bb",
        "protocol": protocol,
        "src_port": random.randint(20000, 60000),
        "dst_port": 80,
        "packet_size": random.randint(60, 1400),
        "ttl": 64,
        "flags": "S",
        "inter_arrival": 0.01,
        "connection_rate": 12,
        "flow_packet_count": random.randint(1, 20),
        "flow_byte_count": random.randint(1000, 20000),
    }


def simulate_port_scan():
    for port in range(20, 32):
        feature = base_feature()
        feature["dst_port"] = port
        result = post_feature(feature)
        print(port, result.get("alarm_id"))


def simulate_arp_spoofing():
    first = base_feature(protocol="ARP")
    first.update({"src_ip": "192.168.1.1", "src_mac": "00:aa:00:aa:00:aa"})
    post_feature(first)
    second = dict(first)
    second.update({"timestamp": time.time(), "src_mac": "de:ad:be:ef:00:01"})
    print(post_feature(second))


def simulate_high_frequency():
    for _ in range(90):
        feature = base_feature(src_ip="192.168.1.88")
        feature["timestamp"] = time.time()
        print(post_feature(feature).get("alarm_id"))


def simulate_ml_anomaly():
    feature = base_feature(src_ip="192.168.1.66", dst_ip="192.168.1.10")
    feature.update(
        {
            "packet_size": 60000,
            "ttl": 12,
            "dst_port": 3389,
            "inter_arrival": 0.001,
            "connection_rate": 60,
            "flow_packet_count": 400,
            "flow_byte_count": 4_000_000,
        }
    )
    print(post_feature(feature))


def main():
    parser = argparse.ArgumentParser(description="向 Flask API 发送模拟流量特征，便于课堂/答辩演示。")
    parser.add_argument("kind", choices=["arp", "scan", "freq", "ml"])
    args = parser.parse_args()
    {"arp": simulate_arp_spoofing, "scan": simulate_port_scan, "freq": simulate_high_frequency, "ml": simulate_ml_anomaly}[args.kind]()


if __name__ == "__main__":
    main()
