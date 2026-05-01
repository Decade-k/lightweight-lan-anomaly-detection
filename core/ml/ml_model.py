import json
from datetime import datetime
from pathlib import Path
from typing import Any

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from config.settings import DEFAULT_TRAIN_DATASET, ML_MODEL_VERSION, MODEL_META_PATH, MODEL_PATH


FEATURE_COLUMNS = [
    "packet_count",
    "tcp_count",
    "udp_count",
    "arp_count",
    "unique_dst_ports",
    "unique_dst_ips",
    "avg_packet_size",
    "max_packet_size",
    "connection_rate",
    "arp_request_count",
    "arp_reply_count",
    "ip_mac_change_count",
]


class MLModel:
    """Random forest wrapper for time-window anomaly detection."""

    def __init__(
        self,
        model_path: str | Path = MODEL_PATH,
        meta_path: str | Path = MODEL_META_PATH,
    ):
        self.model_path = Path(model_path)
        self.meta_path = Path(meta_path)
        self.model: RandomForestClassifier | None = None
        self.model_version = ML_MODEL_VERSION
        self.metrics: dict[str, Any] = {}
        self.feature_columns = FEATURE_COLUMNS[:]
        self.trained_at: str | None = None
        self.model_loaded = False
        self.dataset_source: str | None = None
        self.sample_count = 0
        self.normal_count = 0
        self.attack_count = 0
        self.notes = ""
        self.load_model()

    def load_model(self) -> None:
        self.model = None
        self.model_loaded = False
        self.metrics = {}
        self.trained_at = None
        self.feature_columns = FEATURE_COLUMNS[:]
        self.dataset_source = None
        self.sample_count = 0
        self.normal_count = 0
        self.attack_count = 0
        self.notes = ""
        if not self.model_path.exists():
            return
        try:
            payload = joblib.load(self.model_path)
            if not isinstance(payload, dict):
                raise ValueError("unexpected model payload")
            self.model = payload["model"]
            self.model_version = payload.get("model_version", self.model_version)
            self.metrics = payload.get("metrics", {})
            self.feature_columns = payload.get("feature_columns", FEATURE_COLUMNS[:])
            self.model_loaded = self.model is not None
            if self.meta_path.exists():
                meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
                self.trained_at = meta.get("trained_at")
                self.feature_columns = meta.get("feature_columns", self.feature_columns)
                self.metrics = meta.get("metrics", self.metrics)
                self.model_version = meta.get("model_version", self.model_version)
                self.dataset_source = meta.get("dataset_source")
                self.sample_count = int(meta.get("sample_count", 0) or 0)
                self.normal_count = int(meta.get("normal_count", 0) or 0)
                self.attack_count = int(meta.get("attack_count", 0) or 0)
                self.notes = str(meta.get("notes") or "")
        except Exception:
            self.model = None
            self.model_loaded = False
            self.metrics = {}
            self.trained_at = None
            self.dataset_source = None
            self.sample_count = 0
            self.normal_count = 0
            self.attack_count = 0
            self.notes = ""

    @staticmethod
    def _validate_dataset(data: pd.DataFrame) -> None:
        missing = [column for column in FEATURE_COLUMNS + ["label"] if column not in data.columns]
        if missing:
            raise ValueError(f"missing required columns: {', '.join(missing)}")

    def train_from_csv(
        self,
        data_path: str | Path,
        model_path: str | Path | None = None,
        dataset_source: str = "custom_csv",
        notes: str = "",
    ) -> dict[str, Any]:
        csv_path = Path(data_path)
        if not csv_path.exists():
            raise FileNotFoundError(f"dataset not found: {csv_path}")
        data = pd.read_csv(csv_path)
        self._validate_dataset(data)

        X = data[FEATURE_COLUMNS]
        y = data["label"].astype(int)
        X_train, X_test, y_train, y_test = train_test_split(
            X,
            y,
            test_size=0.2,
            random_state=42,
            stratify=y,
        )

        self.model = RandomForestClassifier(
            n_estimators=160,
            max_depth=12,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=42,
            n_jobs=1,
        )
        self.model.fit(X_train, y_train)

        y_pred = self.model.predict(X_test)
        y_proba = self.model.predict_proba(X_test)[:, 1]
        confusion = confusion_matrix(y_test, y_pred).tolist()
        feature_importances = {
            name: round(float(score), 6)
            for name, score in zip(FEATURE_COLUMNS, self.model.feature_importances_)
        }
        self.trained_at = datetime.now().isoformat(timespec="seconds")
        self.dataset_source = dataset_source
        self.sample_count = int(len(data))
        self.normal_count = int((y == 0).sum())
        self.attack_count = int((y == 1).sum())
        self.notes = notes
        self.metrics = {
            "dataset": str(csv_path),
            "dataset_source": dataset_source,
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "confusion_matrix": confusion,
            "feature_importances": feature_importances,
            "test_size": int(len(X_test)),
            "train_size": int(len(X_train)),
            "avg_anomaly_probability": round(float(y_proba.mean()), 4),
        }
        self.feature_columns = FEATURE_COLUMNS[:]
        self.model_version = ML_MODEL_VERSION
        self.model_loaded = True

        if model_path is not None:
            self.model_path = Path(model_path)
        self.save_model()
        return self.metrics

    def train_model(self, data_path: str | Path | None = None) -> dict[str, Any]:
        dataset_path = Path(data_path) if data_path else DEFAULT_TRAIN_DATASET
        return self.train_from_csv(dataset_path, dataset_source="demo_generated")

    def vectorize(self, features: dict[str, Any]) -> pd.DataFrame:
        row = {column: float(features.get(column, 0) or 0) for column in FEATURE_COLUMNS}
        return pd.DataFrame([row], columns=FEATURE_COLUMNS)

    def predict(self, features: dict[str, Any]) -> tuple[int, float, dict[str, Any]] | None:
        if not self.model_loaded or self.model is None:
            return None
        vector = self.vectorize(features)
        prediction = int(self.model.predict(vector)[0])
        probability = float(self.model.predict_proba(vector)[0][1])
        return prediction, probability, vector.iloc[0].to_dict()

    def save_model(self) -> None:
        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        self.meta_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "model": self.model,
                "model_version": self.model_version,
                "metrics": self.metrics,
                "feature_columns": self.feature_columns,
            },
            self.model_path,
        )
        meta = {
            "model_version": self.model_version,
            "trained_at": self.trained_at,
            "dataset_source": self.dataset_source,
            "sample_count": self.sample_count,
            "normal_count": self.normal_count,
            "attack_count": self.attack_count,
            "feature_columns": self.feature_columns,
            "metrics": self.metrics,
            "notes": self.notes,
        }
        self.meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

    def status(self) -> dict[str, Any]:
        return {
            "model_loaded": self.model_loaded,
            "model_path": str(self.model_path),
            "model_version": self.model_version if self.model_loaded else "未训练",
            "trained_at": self.trained_at,
            "feature_count": len(self.feature_columns),
            "dataset_source": self.dataset_source,
            "sample_count": self.sample_count,
            "normal_count": self.normal_count,
            "attack_count": self.attack_count,
            "metrics": self.metrics,
            "notes": self.notes,
        }

    def metrics_json(self) -> str:
        return json.dumps(self.metrics, ensure_ascii=False, indent=2)
