import os
import tempfile
import time
import unittest
from pathlib import Path

from core.database import Database
from core.detection_engine import DetectionEngine
from core.ml.ml_model import MLModel
from core.rules.rule_detector import RuleDetector
from scripts.generate_demo_dataset import generate_dataset


class PrototypeTest(unittest.TestCase):
    def test_port_scan_rule_is_aggregated(self):
        detector = RuleDetector()
        first_alarm = None
        for port in range(1, 100):
            result = detector.detect(
                {
                    "timestamp": time.time(),
                    "src_ip": "192.168.42.128",
                    "dst_ip": "192.168.232.85",
                    "protocol": "TCP",
                    "dst_port": port,
                    "packet_size": 60,
                    "flags": "S",
                }
            )
            if result[0]:
                first_alarm = result
                break
        self.assertIsNotNone(first_alarm)
        self.assertEqual(first_alarm[3], "port_scan")
        self.assertEqual(first_alarm[2], "high")

        duplicates = 0
        for port in range(100, 160):
            duplicates += int(
                detector.detect(
                    {
                        "timestamp": time.time(),
                        "src_ip": "192.168.42.128",
                        "dst_ip": "192.168.232.85",
                        "protocol": "TCP",
                        "dst_port": port,
                        "packet_size": 60,
                        "flags": "S",
                    }
                )[0]
            )
        self.assertEqual(duplicates, 0)

    def test_high_frequency_rule_is_aggregated_by_actor_and_target(self):
        detector = RuleDetector()
        first_alarm = None
        for _ in range(90):
            result = detector.detect(
                {
                    "timestamp": time.time(),
                    "src_ip": "192.168.42.128",
                    "dst_ip": "192.168.232.192",
                    "protocol": "TCP",
                    "dst_port": 80,
                    "packet_size": 60,
                    "flags": "S",
                }
            )
            if result[0]:
                first_alarm = result
                break
        self.assertIsNotNone(first_alarm)
        self.assertEqual(first_alarm[3], "high_frequency")
        self.assertIn("192.168.232.192", first_alarm[1])

        duplicate_count = 0
        for _ in range(20):
            duplicate_count += int(
                detector.detect(
                    {
                        "timestamp": time.time(),
                        "src_ip": "192.168.42.128",
                        "dst_ip": "192.168.232.192",
                        "protocol": "TCP",
                        "dst_port": 80,
                        "packet_size": 60,
                        "flags": "S",
                    }
                )[0]
            )
        self.assertEqual(duplicate_count, 0)

    def test_tcp_response_packets_do_not_trigger_high_frequency_source_blame(self):
        detector = RuleDetector()
        detections = []
        for _ in range(120):
            detections.append(
                detector.detect(
                    {
                        "timestamp": time.time(),
                        "src_ip": "192.168.232.192",
                        "dst_ip": "192.168.42.128",
                        "protocol": "TCP",
                        "src_port": 80,
                        "dst_port": 43000,
                        "packet_size": 60,
                        "flags": "SA",
                    }
                )[0]
            )
        self.assertFalse(any(detections))

    def test_ml_window_detection_gracefully_handles_missing_model(self):
        fd, db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            db = Database(Path(db_path))
            engine = DetectionEngine(db=db)
            engine.ml_model.model_loaded = False
            engine.ml_model.model = None
            result = engine.process_features(
                {
                    "timestamp": time.time(),
                    "src_ip": "192.168.1.60",
                    "dst_ip": "192.168.1.10",
                    "protocol": "TCP",
                    "src_port": 33333,
                    "dst_port": 3389,
                    "packet_size": 500,
                    "connection_rate": 5,
                    "flags": "S",
                },
                persist=True,
            )
            self.assertIn("detection", result)
            self.assertFalse(result["detection"]["is_attack"])
        finally:
            try:
                os.remove(db_path)
            except OSError:
                pass

    def test_ml_normal_prediction_is_saved_to_results_table(self):
        fd, db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            db = Database(Path(db_path))
            engine = DetectionEngine(db=db)
            engine.ml_model.model_loaded = True
            engine.ml_model.model_version = "test-model"

            def fake_predict(features):
                return 0, 0.31, {name: float(features.get(name, 0) or 0) for name in engine.ml_model.feature_columns}

            engine.ml_model.predict = fake_predict

            base = time.time()
            first = engine.process_features(
                {
                    "timestamp": base,
                    "src_ip": "192.168.1.60",
                    "dst_ip": "192.168.1.10",
                    "protocol": "TCP",
                    "src_port": 33333,
                    "dst_port": 3389,
                    "packet_size": 500,
                    "connection_rate": 5,
                    "flags": "S",
                },
                persist=True,
            )
            second = engine.process_features(
                {
                    "timestamp": base + engine.ml_window_seconds + 1,
                    "src_ip": "192.168.1.60",
                    "dst_ip": "192.168.1.10",
                    "protocol": "TCP",
                    "src_port": 33333,
                    "dst_port": 3389,
                    "packet_size": 400,
                    "connection_rate": 4,
                    "flags": "S",
                },
                persist=True,
            )

            self.assertFalse(first["detection"]["is_attack"])
            self.assertFalse(second["detection"]["is_attack"])
            rows = db.query("SELECT prediction, probability, model_version FROM model_results ORDER BY id DESC LIMIT 5")
            self.assertTrue(rows)
            self.assertEqual(rows[0]["prediction"], 0)
            self.assertEqual(rows[0]["model_version"], "test-model")
        finally:
            try:
                os.remove(db_path)
            except OSError:
                pass

    def test_demo_dataset_and_model_training(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            dataset_path = Path(temp_dir) / "train.csv"
            model_path = Path(temp_dir) / "rf_model.joblib"
            meta_path = Path(temp_dir) / "model_meta.json"
            generate_dataset(dataset_path)
            self.assertTrue(dataset_path.exists())
            model = MLModel(model_path=model_path, meta_path=meta_path)
            metrics = model.train_from_csv(dataset_path, model_path=model_path)
            self.assertTrue(model_path.exists())
            self.assertTrue(meta_path.exists())
            self.assertIn("accuracy", metrics)
            self.assertIn("feature_importances", metrics)


if __name__ == "__main__":
    unittest.main()
