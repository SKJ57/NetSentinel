"""
NetSentinel — ML Training Script
Trains two models on NF-UNSW-NB15-V2:
  1. IsolationForest   — anomaly detector (trained on benign flows only)
  2. RandomForest      — multi-class attack classifier (10 categories)

Usage:
    python -m backend.ml.train

Models are saved to models/anomaly.joblib and models/classifier.joblib
"""

import os
import time
import warnings
import numpy as np
import pandas as pd
import joblib

from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report, confusion_matrix,
    roc_auc_score, f1_score
)

warnings.filterwarnings("ignore")

# ── Feature columns (must match feature_extractor.py FEATURE_NAMES) ──────────
FEATURE_COLS = [
    "FLOW_DURATION_MILLISECONDS",
    "IN_BYTES",
    "OUT_BYTES",
    "IN_PKTS",
    "OUT_PKTS",
    "TCP_FLAGS",
    "CLIENT_TCP_FLAGS",
    "SERVER_TCP_FLAGS",
    "PROTOCOL",
    "L4_SRC_PORT",
    "L4_DST_PORT",
    "SRC_TO_DST_SECOND_BYTES",
    "DST_TO_SRC_SECOND_BYTES",
    "MIN_TTL",
    "MAX_TTL",
    "LONGEST_FLOW_PKT",
    "SHORTEST_FLOW_PKT",
    "NUM_PKTS_UP_TO_128_BYTES",
    "NUM_PKTS_128_TO_256_BYTES",
    "NUM_PKTS_256_TO_512_BYTES",
    "NUM_PKTS_512_TO_1024_BYTES",
    "NUM_PKTS_1024_TO_1514_BYTES",
]

DATASET_PATH = "datasets/NF-UNSW-NB15-V2.parquet"
MODEL_DIR = "models"


def load_and_preprocess(path: str):
    print(f"[1/5] Loading dataset: {path}")
    df = pd.read_parquet(path)
    print(f"      Loaded {len(df):,} rows × {len(df.columns)} columns")

    # Keep only the feature columns + labels
    missing = [c for c in FEATURE_COLS if c not in df.columns]
    if missing:
        raise ValueError(f"Missing columns in dataset: {missing}")

    X = df[FEATURE_COLS].copy()
    y_binary = df["Label"].values          # 0 = benign, 1 = attack
    y_attack = df["Attack"].values         # attack category string

    # Clean: replace inf / NaN with 0
    X.replace([np.inf, -np.inf], np.nan, inplace=True)
    X.fillna(0, inplace=True)

    print(f"      Benign: {(y_binary == 0).sum():,}  |  Attack: {(y_binary == 1).sum():,}")
    print(f"      Attack categories: {sorted(df['Attack'].unique())}")

    return X.values.astype(np.float32), y_binary, y_attack


def train_anomaly_detector(X_benign, scaler):
    print(f"\n[3/5] Training IsolationForest on benign flows only...")
    t0 = time.time()

    X_benign_scaled = scaler.transform(X_benign)

    # Contamination = 0 because we train ONLY on benign (no attacks present)
    iso = IsolationForest(
        n_estimators=200,
        contamination=0.01,   # 1% expected anomaly rate during inference
        max_samples="auto",
        random_state=42,
        n_jobs=-1,
    )
    iso.fit(X_benign_scaled)
    print(f"      Done in {time.time() - t0:.1f}s")
    return iso


def train_classifier(X_train, y_train, X_test, y_test, label_encoder, scaler):
    print("\n[4/5] Training RandomForest classifier (multi-class)…")
    t0 = time.time()

    X_train_s = scaler.transform(X_train)
    X_test_s  = scaler.transform(X_test)

    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        min_samples_leaf=5,
        class_weight="balanced",   # handles 96% benign / 4% attack imbalance
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(X_train_s, y_train)
    print(f"      Done in {time.time() - t0:.1f}s")

    # Evaluate
    y_pred = rf.predict(X_test_s)
    y_prob = rf.predict_proba(X_test_s)

    print("\n-- Classification Report ------------------------------------------")
    print(classification_report(
        y_test, y_pred,
        target_names=label_encoder.classes_,
        digits=3,
    ))

    f1 = f1_score(y_test, y_pred, average="weighted")
    print(f"  Weighted F1: {f1:.4f}")

    return rf


def main():
    os.makedirs(MODEL_DIR, exist_ok=True)

    # -- Load ----------------------------------------------------------------
    X, y_binary, y_attack = load_and_preprocess(DATASET_PATH)

    # -- Encode attack labels ------------------------------------------------
    print("\n[2/5] Encoding labels and splitting dataset...")
    le = LabelEncoder()
    y_encoded = le.fit_transform(y_attack)
    print(f"      Classes: {list(le.classes_)}")

    # Stratified split (keep same class ratios in train/test)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded,
        test_size=0.2,
        random_state=42,
        stratify=y_encoded,
    )
    print(f"      Train: {len(X_train):,}  |  Test: {len(X_test):,}")

    # -- Fit scaler on training data ONLY ------------------------------------
    scaler = StandardScaler()
    scaler.fit(X_train)

    # -- IsolationForest: train on benign training rows only -----------------
    benign_label = le.transform(["Benign"])[0]
    X_benign_train = X_train[y_train == benign_label]
    iso = train_anomaly_detector(X_benign_train, scaler)

    # Evaluate anomaly detector on test set (binary: benign vs attack)
    print("\n-- Anomaly Detector Evaluation ------------------------------------")
    iso_scores = iso.decision_function(scaler.transform(X_test))
    # IsolationForest: negative score = more anomalous -> predict 1 (attack)
    iso_preds = (iso_scores < 0).astype(int)
    y_test_binary = (y_test != benign_label).astype(int)
    f1_anom = f1_score(y_test_binary, iso_preds, zero_division=0)
    try:
        auc = roc_auc_score(y_test_binary, -iso_scores)
        print(f"  AUC-ROC: {auc:.4f}  |  F1 (binary): {f1_anom:.4f}")
    except Exception:
        print(f"  F1 (binary): {f1_anom:.4f}")

    # -- RandomForest classifier ---------------------------------------------
    rf = train_classifier(X_train, y_train, X_test, y_test, le, scaler)

    # -- Save everything -----------------------------------------------------
    print("\n[5/5] Saving models...")

    anomaly_path = os.path.join(MODEL_DIR, "anomaly.joblib")
    joblib.dump({
        "model": iso,
        "scaler": scaler,
        "feature_names": FEATURE_COLS,
        "benign_label_idx": int(benign_label),
    }, anomaly_path)
    print(f"      Anomaly detector -> {anomaly_path}")

    classifier_path = os.path.join(MODEL_DIR, "classifier.joblib")
    joblib.dump({
        "model": rf,
        "scaler": scaler,
        "label_encoder": le,
        "feature_names": FEATURE_COLS,
        "classes": list(le.classes_),
    }, classifier_path)
    print(f"      Classifier       -> {classifier_path}")

    print("\nTraining complete. Models ready for inference.\n")


if __name__ == "__main__":
    main()
