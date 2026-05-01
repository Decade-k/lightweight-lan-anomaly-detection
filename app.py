import threading
import time
from typing import Any

from flask import Flask, jsonify, render_template, request

from alarm.alarm_manager import AlarmManager
from capture.packet_capture import PacketCapture
from config.settings import DEFAULT_TRAIN_DATASET, NSL_KDD_MAPPED_DATASET, ONLINE_TIMEOUT, RECENT_TRAFFIC_LIMIT
from core.database import Database
from core.detection_engine import DetectionEngine

app = Flask(
    __name__,
    template_folder="web/templates",
    static_folder="web/static",
    static_url_path="/static",
)

db = Database()
capture = PacketCapture()
detection_engine = DetectionEngine(db=db)
alarm_manager = AlarmManager(db=db)

is_capturing = False
capture_thread: threading.Thread | None = None
worker_thread: threading.Thread | None = None
recent_traffic: list[dict[str, Any]] = []

TRAINING_DATASETS = {
    "demo_generated": DEFAULT_TRAIN_DATASET,
    "nsl_kdd_mapped": NSL_KDD_MAPPED_DATASET,
}


def capture_worker() -> None:
    global is_capturing
    while is_capturing:
        packets = capture.get_packets(max_packets=100)
        for packet in packets:
            try:
                features = capture.extract_features(packet)
                result = detection_engine.process_features(features)
                append_recent_traffic(features, result["detection"])
                if result["alarm"]:
                    alarm_manager.add_alarm(result["alarm"])
            except Exception as exc:
                app.logger.exception("packet processing failed: %s", exc)
        capture.clear_old_flows()
        time.sleep(0.1)


def append_recent_traffic(features: dict[str, Any], detection: dict[str, Any]) -> None:
    if not features.get("src_ip") and not features.get("dst_ip"):
        return
    recent_traffic.append(
        {
            "timestamp": features.get("timestamp", time.time()),
            "src_ip": features.get("src_ip"),
            "dst_ip": features.get("dst_ip"),
            "protocol": features.get("protocol"),
            "src_port": features.get("src_port"),
            "dst_port": features.get("dst_port"),
            "packet_size": features.get("packet_size"),
            "connection_rate": features.get("connection_rate"),
            "is_attack": detection.get("is_attack", False),
            "detection_type": detection.get("detection_type"),
        }
    )
    del recent_traffic[:-RECENT_TRAFFIC_LIMIT]


def clear_runtime_state(clear_devices: bool = False) -> None:
    recent_traffic.clear()
    capture.clear_runtime_state()
    if clear_devices:
        detection_engine.clear_caches()


def wait_for_capture_threads(timeout: float = 3.0) -> None:
    global capture_thread, worker_thread
    for thread in (capture_thread, worker_thread):
        if thread and thread.is_alive():
            thread.join(timeout=timeout)
    if capture_thread and not capture_thread.is_alive():
        capture_thread = None
    if worker_thread and not worker_thread.is_alive():
        worker_thread = None


def start_capture_threads(interface: str | None = None) -> None:
    global capture_thread, worker_thread, is_capturing
    is_capturing = True
    capture_thread = threading.Thread(target=capture.start_capture, kwargs={"interface": interface}, daemon=True)
    worker_thread = threading.Thread(target=capture_worker, daemon=True)
    capture_thread.start()
    worker_thread.start()


def stop_capture_threads() -> None:
    global is_capturing
    is_capturing = False
    capture.stop_capture()
    wait_for_capture_threads()


@app.route("/")
def index():
    return render_template("index.html")


@app.get("/api/health")
def health():
    return jsonify({"status": "ok", "is_capturing": is_capturing})


@app.get("/api/capture-status")
def get_capture_status():
    device_stats = db.get_device_stats(online_timeout=ONLINE_TIMEOUT)
    return jsonify(
        {
            "is_capturing": is_capturing,
            "buffer_size": len(capture.packet_buffer),
            "interface": capture.get_interface_info(),
            **device_stats,
        }
    )


@app.get("/api/interfaces")
def get_interfaces():
    if not capture.interface_candidates:
        capture.resolve_interface()
    return jsonify(capture.get_interfaces())


@app.post("/api/start-capture")
@app.get("/api/start-capture")
def start_capture_api():
    if is_capturing:
        return jsonify({"status": "error", "message": "抓包已经在运行中"}), 400
    interface = request.args.get("interface") or None
    if interface:
        capture.set_manual_interface(interface)
    start_capture_threads(interface=interface)
    return jsonify({"status": "success", "message": "抓包已开始"})


@app.post("/api/stop-capture")
@app.get("/api/stop-capture")
def stop_capture_api():
    stop_capture_threads()
    return jsonify({"status": "success", "message": "抓包已停止"})


@app.post("/api/capture/interface")
def set_capture_interface():
    data = request.get_json(force=True)
    interface_name = (data.get("name") or "").strip()
    available_names = {item["name"] for item in capture.get_interfaces()}
    if interface_name and interface_name not in available_names:
        return jsonify({"status": "error", "message": f"未找到网卡 {interface_name}"}), 400

    was_running = is_capturing
    if was_running:
        stop_capture_threads()

    selected = capture.set_manual_interface(interface_name)
    if selected is None:
        return jsonify({"status": "error", "message": "未找到可用网卡"}), 400

    if was_running:
        start_capture_threads(interface=selected.name)

    return jsonify(
        {
            "status": "success",
            "message": f"监听网卡已切换为 {selected.name} ({selected.ip})",
            "interface": capture.get_interface_info(),
            "is_capturing": is_capturing,
        }
    )


@app.get("/api/devices")
@app.get("/api/hosts")
def get_devices():
    rows = db.get_devices_with_status(
        limit=request.args.get("limit", 100, type=int),
        online_timeout=ONLINE_TIMEOUT,
        include_all=request.args.get("include_all", 0, type=int) == 1,
    )
    return jsonify(rows)


@app.get("/api/device-stats")
def get_device_stats():
    return jsonify(db.get_device_stats(online_timeout=ONLINE_TIMEOUT))


@app.post("/api/discovery/scan")
def discovery_scan():
    iface_info = capture.get_interface_info()
    suppress_until = detection_engine.rule_detector.begin_discovery_suppression(
        iface_info.get("ip"),
        iface_info.get("mac"),
        seconds=2,
    )
    print(
        "[discovery] active discovery started: "
        f"interface={iface_info.get('name') or '-'} "
        f"suppress_until={suppress_until:.3f}"
    )
    try:
        discovered = capture.active_discovery(timeout=2, suppress_detection=True)
    finally:
        detection_engine.rule_detector.end_discovery_suppression()
        print("[discovery] active discovery finished")

    for item in discovered:
        db.upsert_device(item)
    if iface_info.get("ip") and iface_info.get("mac"):
        local = db.get_device_by_ip(iface_info["ip"])
        if local:
            db.mark_device_role(local["id"], is_local=True)
    gateway_ip = iface_info.get("gateway_ip")
    if gateway_ip:
        gateway = db.get_device_by_ip(gateway_ip)
        if gateway:
            db.mark_device_role(gateway["id"], is_gateway=True)
    cleaned = db.cleanup_invalid_devices()
    return jsonify({"status": "success", "discovered_count": len(discovered), "cleaned_invalid": cleaned})


@app.post("/api/devices/<int:device_id>/authorize")
def authorize_device(device_id: int):
    db.update_device_authorization(device_id, True)
    return jsonify({"status": "success", "device_id": device_id, "is_authorized": True})


@app.post("/api/devices/<int:device_id>/unauthorize")
def unauthorize_device(device_id: int):
    db.update_device_authorization(device_id, False)
    return jsonify({"status": "success", "device_id": device_id, "is_authorized": False})


@app.post("/api/devices/<int:device_id>/rename")
def rename_device(device_id: int):
    data = request.get_json(force=True)
    hostname = str(data.get("hostname") or "").strip()
    db.rename_device(device_id, hostname)
    return jsonify({"status": "success", "device_id": device_id, "hostname": hostname})


@app.post("/api/devices/<int:device_id>/mark-trusted")
def mark_trusted(device_id: int):
    db.mark_device_trusted(device_id, True)
    return jsonify({"status": "success", "device_id": device_id, "is_authorized": True})


@app.post("/api/devices/<int:device_id>/mark-gateway")
def mark_gateway(device_id: int):
    db.mark_device_role(device_id, is_gateway=True)
    return jsonify({"status": "success", "device_id": device_id, "is_gateway": True})


@app.post("/api/devices/<int:device_id>/mark-local")
def mark_local(device_id: int):
    db.mark_device_role(device_id, is_local=True)
    return jsonify({"status": "success", "device_id": device_id, "is_local": True})


@app.get("/api/traffic")
@app.get("/api/normal-traffic")
def get_traffic():
    limit = request.args.get("limit", 50, type=int)
    if request.path.endswith("normal-traffic"):
        return jsonify([item for item in recent_traffic[-limit:] if not item.get("is_attack")])
    rows = db.query(
        """
        SELECT id, timestamp, src_ip, dst_ip, protocol, src_port, dst_port,
               packet_size, inter_arrival, connection_rate, flow_packet_count
        FROM traffic_logs
        ORDER BY timestamp DESC
        LIMIT ?
        """,
        (limit,),
    )
    return jsonify(rows)


@app.post("/api/traffic")
def receive_traffic():
    features = request.get_json(force=True)
    result = detection_engine.process_features(features)
    append_recent_traffic(features, result["detection"])
    alarm_id = None
    if result["alarm"]:
        alarm_id = alarm_manager.add_alarm(result["alarm"])
    return jsonify({"status": "success", "alarm_id": alarm_id, **result})


@app.post("/api/detect")
def detect_api():
    features = request.get_json(force=True)
    result = detection_engine.process_features(features, persist=False)
    return jsonify(result["detection"])


@app.get("/api/alarms")
def get_alarms():
    limit = request.args.get("limit", 50, type=int)
    offset = request.args.get("offset", 0, type=int)
    return jsonify(alarm_manager.get_alarms(limit=limit, offset=offset))


@app.post("/api/clear/traffic")
def clear_traffic():
    db.clear_table("traffic_logs")
    recent_traffic.clear()
    capture.clear_runtime_state()
    return jsonify({"status": "success"})


@app.post("/api/clear/alarms")
def clear_alarms():
    alarm_manager.clear_alarms()
    return jsonify({"status": "success"})


@app.post("/api/clear/devices")
def clear_devices():
    db.clear_table("devices")
    clear_runtime_state(clear_devices=True)
    return jsonify({"status": "success"})


@app.post("/api/clear/model-results")
def clear_model_results():
    db.clear_table("model_results")
    return jsonify({"status": "success"})


@app.post("/api/clear/all")
def clear_all():
    stop_capture_threads()
    for table in ("traffic_logs", "anomaly_alarms", "devices", "model_results"):
        if table == "anomaly_alarms":
            alarm_manager.clear_alarms()
        else:
            db.clear_table(table)
    clear_runtime_state(clear_devices=True)
    return jsonify({"status": "success"})


@app.post("/api/devices/cleanup-invalid")
def cleanup_invalid_devices():
    removed = db.cleanup_invalid_devices()
    return jsonify({"status": "success", "removed": removed})


@app.get("/api/alarm-stats")
def get_alarm_stats():
    return jsonify(alarm_manager.get_alarm_stats())


@app.post("/api/alarms/<int:alarm_id>/status")
def mark_alarm(alarm_id: int):
    data = request.get_json(force=True)
    alarm_manager.mark_alarm(alarm_id, data.get("status", "handled"))
    return jsonify({"status": "success"})


@app.get("/api/model/results")
def get_model_results():
    rows = db.query(
        """
        SELECT id, timestamp, traffic_log_id, src_ip, dst_ip, prediction,
               probability, model_version, summary, features
        FROM model_results
        ORDER BY timestamp DESC
        LIMIT ?
        """,
        (request.args.get("limit", 30, type=int),),
    )
    return jsonify(rows)


@app.post("/api/model/train")
def train_model():
    payload = request.get_json(silent=True) or {}
    source = str(payload.get("source") or "").strip()
    if source not in TRAINING_DATASETS:
        return jsonify(
            {
                "status": "error",
                "message": "请先明确选择训练数据源，再执行重新训练。",
                "available_sources": sorted(TRAINING_DATASETS),
            }
        ), 400
    try:
        dataset_path = TRAINING_DATASETS[source]
        notes = (
            "NSL-KDD 为连接级公开数据集，已近似映射为本系统实时窗口特征；ARP 相关检测仍由规则引擎负责。"
            if source == "nsl_kdd_mapped"
            else "随机森林模型基于当前系统 12 维窗口特征训练。"
        )
        metrics = detection_engine.ml_model.train_from_csv(
            dataset_path,
            model_path=detection_engine.ml_model.model_path,
            dataset_source=source,
            notes=notes,
        )
        return jsonify(
            {
                "status": "success",
                "source": source,
                "dataset": str(dataset_path),
                "metrics": metrics,
                "model": detection_engine.ml_model.status(),
            }
        )
    except FileNotFoundError as exc:
        return jsonify({"status": "error", "message": str(exc)}), 400
    except ValueError as exc:
        return jsonify({"status": "error", "message": str(exc)}), 400


@app.get("/api/model/metrics")
def model_metrics():
    return jsonify(
        {
            "model_version": detection_engine.ml_model.model_version if detection_engine.ml_model.model_loaded else "未训练",
            "threshold": detection_engine.ml_threshold,
            "metrics": detection_engine.ml_model.metrics,
        }
    )


@app.get("/api/model/status")
def model_status():
    return jsonify(detection_engine.ml_model.status())


@app.get("/api/config")
def get_config():
    return jsonify(db.query("SELECT key, value, description, updated_at FROM system_config ORDER BY key"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
