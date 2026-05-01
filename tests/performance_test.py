import statistics
import time

from core.detection_engine import DetectionEngine


def sample_feature(i):
    return {
        "timestamp": time.time(),
        "src_ip": f"192.168.1.{20 + i % 20}",
        "dst_ip": "192.168.1.10",
        "protocol": "TCP",
        "src_port": 20000 + i,
        "dst_port": 80 + i % 8,
        "packet_size": 100 + i % 1200,
        "ttl": 64,
        "flags": "S",
        "inter_arrival": 0.02,
        "connection_rate": i % 10,
        "flow_packet_count": i % 50,
        "flow_byte_count": 1000 + i * 20,
    }


def main(count=1000):
    engine = DetectionEngine()
    costs = []
    start = time.time()
    for i in range(count):
        t0 = time.time()
        engine.process_features(sample_feature(i), persist=False)
        costs.append(time.time() - t0)
    total = time.time() - start
    print("=== 性能测试结果 ===")
    print(f"处理样本数: {count}")
    print(f"总耗时: {total:.4f}s")
    print(f"平均检测延迟: {statistics.mean(costs):.6f}s")
    print(f"最大检测延迟: {max(costs):.6f}s")
    print(f"吞吐量: {count / total:.2f} samples/s")


if __name__ == "__main__":
    main()
