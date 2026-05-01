from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATASET_DIR = DATA_DIR / "datasets"
MODEL_DIR = DATA_DIR / "models"
RAW_DATA_DIR = DATA_DIR / "raw"
NSL_KDD_RAW_DIR = RAW_DATA_DIR / "nsl_kdd"

DATA_DIR.mkdir(exist_ok=True)
DATASET_DIR.mkdir(exist_ok=True)
MODEL_DIR.mkdir(exist_ok=True)
RAW_DATA_DIR.mkdir(exist_ok=True)
NSL_KDD_RAW_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / "lan_ids.db"
MODEL_PATH = MODEL_DIR / "rf_model.joblib"
MODEL_META_PATH = MODEL_DIR / "model_meta.json"
DEFAULT_TRAIN_DATASET = DATASET_DIR / "train.csv"
NSL_KDD_MAPPED_DATASET = DATASET_DIR / "train_nsl_kdd.csv"
ALARM_LOG_PATH = DATA_DIR / "alarms.log"

CAPTURE_INTERFACE = None
CAPTURE_FILTER = None
CAPTURE_BUFFER_SIZE = 1000
CAPTURE_PROBE_SECONDS = 0
CAPTURE_GATEWAY_IP = None

ML_PROBABILITY_THRESHOLD = 0.72
ML_WINDOW_SECONDS = 5
ML_MODEL_VERSION = "rf-window-v1"

RECENT_TRAFFIC_LIMIT = 200
ONLINE_TIMEOUT = 120
UNAUTHORIZED_ALERT_DEDUPE_SECONDS = 60

DISCOVERY_SUPPRESS_EXTRA_SECONDS = 2
