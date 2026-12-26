import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

MODEL_DIR = "models"
DEFAULT_MODEL_PATH = os.path.join(MODEL_DIR, "isolation_forest.joblib")


def engineer_features(data):
    """
    Transforms raw network telemetry into engineered numerical features.
    Computes transmission rates, byte ratios, and log-scaled volume metrics.
    """
    df_feat = pd.DataFrame()

    duration = data["duration"].astype(float)
    src_bytes = data["src_bytes"].astype(float)
    dst_bytes = data["dst_bytes"].astype(float)

    # Core raw features
    df_feat["duration"] = duration
    df_feat["src_bytes"] = src_bytes
    df_feat["dst_bytes"] = dst_bytes

    # Engineered domain features
    # 1. Total bytes throughput per second of connection duration
    df_feat["bytes_per_sec"] = (src_bytes + dst_bytes) / (duration + 1.0)

    # 2. Traffic direction asymmetry ratio
    df_feat["byte_ratio"] = (src_bytes + 1.0) / (dst_bytes + 1.0)

    # 3. Log transforms to prevent skew from massive DDoS or Exfiltration volumes
    df_feat["log_src_bytes"] = np.log1p(src_bytes)
    df_feat["log_dst_bytes"] = np.log1p(dst_bytes)

    return df_feat


def train_model(data, contamination=0.15):
    """
    Trains an Isolation Forest anomaly detection model.
    Accepts engineered features and user-specified contamination threshold.
    """
    # Ensure features are engineered if raw columns passed
    if "bytes_per_sec" not in data.columns:
        data = engineer_features(data)

    model = IsolationForest(
        n_estimators=120,
        contamination=float(contamination),
        random_state=42,
        n_jobs=-1
    )

    model.fit(data)

    # Automatically persist model artifact
    save_model(model)

    return model


def predict(model, data):
    """Generates inlier/outlier predictions (+1 for inliers, -1 for anomalies)."""
    if "bytes_per_sec" not in data.columns:
        data = engineer_features(data)
    return model.predict(data)


def save_model(model, filepath=DEFAULT_MODEL_PATH):
    """Saves trained model to disk using joblib."""
    try:
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        joblib.dump(model, filepath)
        return True
    except Exception as e:
        print(f"[ERROR] Failed to save model: {e}")
        return False


def load_model(filepath=DEFAULT_MODEL_PATH):
    """Loads pre-trained model from disk."""
    try:
        if os.path.exists(filepath):
            return joblib.load(filepath)
    except Exception as e:
        print(f"[ERROR] Failed to load model: {e}")
    return None


def is_model_saved(filepath=DEFAULT_MODEL_PATH):
    """Checks if a saved model artifact exists."""
    return os.path.exists(filepath)