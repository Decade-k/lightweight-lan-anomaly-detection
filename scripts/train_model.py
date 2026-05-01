from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from config.settings import MODEL_PATH
from core.ml.ml_model import MLModel


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Train the random forest anomaly model.")
    parser.add_argument("--data", required=True, help="Path to the training CSV dataset")
    parser.add_argument("--model", default=str(MODEL_PATH), help="Path to the output joblib model")
    parser.add_argument("--source", default="custom_csv", help="Dataset source label stored in model metadata")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    model_path = Path(args.model)
    meta_path = model_path.with_name("model_meta.json")
    ml_model = MLModel(model_path=model_path, meta_path=meta_path)
    notes = (
        "NSL-KDD 为连接级公开数据集，已近似映射为本系统实时窗口特征；"
        "ARP 相关检测仍由规则引擎负责。"
        if args.source == "nsl_kdd_mapped"
        else "随机森林模型基于当前系统 12 维窗口特征训练。"
    )
    metrics = ml_model.train_from_csv(
        args.data,
        model_path=model_path,
        dataset_source=args.source,
        notes=notes,
    )

    print("training complete")
    print(f"model_path: {model_path}")
    print(f"meta_path: {meta_path}")
    print(f"dataset_source: {args.source}")
    print(f"sample_count: {ml_model.sample_count}")
    print(f"normal_count: {ml_model.normal_count}")
    print(f"attack_count: {ml_model.attack_count}")
    print(f"accuracy: {metrics['accuracy']}")
    print(f"precision: {metrics['precision']}")
    print(f"recall: {metrics['recall']}")
    print(f"f1: {metrics['f1']}")
    print(f"confusion_matrix: {metrics['confusion_matrix']}")
    print("feature_importances:")
    print(json.dumps(metrics["feature_importances"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
