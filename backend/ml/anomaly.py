"""
NetSentinel — Two-Stage ML Detector

Stage 1: IsolationForest  — anomaly scoring (is this flow unusual?)
Stage 2: RandomForest     — attack classification (what kind of attack?)

Models are loaded from models/ directory at startup. If not found,
falls back to self-training on the current session's data.
"""

import os
import logging
from typing import List, Tuple, Dict, Optional

logger = logging.getLogger("netsentinel.ml")

try:
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.preprocessing import StandardScaler
    import joblib
    import numpy as np
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    logger.warning("scikit-learn not available — ML detection disabled")

from backend.models import FlowFeatures, SecurityEvent, Severity, DetectionSource, NetworkFlow
from backend.processing.feature_extractor import FeatureExtractor, FEATURE_NAMES
from backend.config import settings

# ── MITRE mappings for known attack categories ────────────────────────────────
_ATTACK_MITRE = {
    "Reconnaissance": ("T1046 — Network Service Scanning", "T1046"),
    "Exploits":       ("T1190 — Exploit Public-Facing Application", "T1190"),
    "DoS":            ("T1498 — Network Denial of Service", "T1498"),
    "Fuzzers":        ("T1059 — Command and Scripting Interpreter", "T1059"),
    "Backdoor":       ("T1071 — Application Layer Protocol", "T1071"),
    "Shellcode":      ("T1059.004 — Unix Shell", "T1059.004"),
    "Worms":          ("T1210 — Exploitation of Remote Services", "T1210"),
    "Generic":        ("T1040 — Network Sniffing", "T1040"),
    "Analysis":       ("T1046 — Network Service Scanning", "T1046"),
}

_ATTACK_SEVERITY = {
    "Exploits":       Severity.CRITICAL,
    "Backdoor":       Severity.CRITICAL,
    "Shellcode":      Severity.CRITICAL,
    "Worms":          Severity.HIGH,
    "DoS":            Severity.HIGH,
    "Reconnaissance": Severity.MEDIUM,
    "Fuzzers":        Severity.MEDIUM,
    "Generic":        Severity.MEDIUM,
    "Analysis":       Severity.LOW,
}

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "models")
ANOMALY_MODEL_PATH    = os.path.join(MODEL_DIR, "anomaly.joblib")
CLASSIFIER_MODEL_PATH = os.path.join(MODEL_DIR, "classifier.joblib")

# Minimum anomaly score to raise an ML alert (0-1)
# Set conservatively low so demo PCAP and short sessions still trigger alerts;
# tune upward in production to reduce false positives.
ANOMALY_THRESHOLD  = getattr(settings, "ML_ANOMALY_THRESHOLD", 0.30)
# Minimum classifier confidence to emit a classified (vs generic anomaly) alert
CLASSIFIER_MIN_CONF = 0.40


class TwoStageDetector:
    """
    Two-stage ML detection pipeline:
    1. IsolationForest scores every flow for anomalousness
    2. RandomForest classifies anomalous flows into attack categories
    """

    def __init__(self):
        self._iso_model: Optional[object] = None
        self._rf_model:  Optional[object] = None
        self._scaler:    Optional[object] = None
        self._classes:   List[str] = []
        self._benign_idx: int = 0
        self._fitted = False        # True when iso model has been fitted

        # Fallback self-training state (used when no pre-trained models found)
        self._session_features: List[List[float]] = []

        if SKLEARN_AVAILABLE:
            self._load_pretrained()

    # ── Model Loading ─────────────────────────────────────────────────────────

    def _load_pretrained(self):
        """Load pre-trained models from disk if available."""
        anomaly_ok     = os.path.exists(ANOMALY_MODEL_PATH)
        classifier_ok  = os.path.exists(CLASSIFIER_MODEL_PATH)

        if anomaly_ok:
            try:
                data = joblib.load(ANOMALY_MODEL_PATH)
                self._iso_model  = data["model"]
                self._scaler     = data["scaler"]
                self._benign_idx = data.get("benign_label_idx", 0)
                self._fitted = True
                logger.info("✓ Pre-trained anomaly model loaded")
            except Exception as e:
                logger.warning(f"Failed to load anomaly model: {e}")

        if classifier_ok:
            try:
                data = joblib.load(CLASSIFIER_MODEL_PATH)
                self._rf_model = data["model"]
                self._classes  = data.get("classes", [])
                # Reuse scaler from classifier bundle if anomaly model not found
                if self._scaler is None:
                    self._scaler = data["scaler"]
                logger.info(f"✓ Pre-trained classifier loaded ({len(self._classes)} classes)")
            except Exception as e:
                logger.warning(f"Failed to load classifier model: {e}")

        if not anomaly_ok and not classifier_ok:
            logger.info("No pre-trained models found — will self-train on session data")
            self._iso_model = IsolationForest(
                n_estimators=100,
                contamination=getattr(settings, "ML_CONTAMINATION", 0.05),
                random_state=42,
            )

    def model_info(self) -> dict:
        """Return metadata about loaded models for the API."""
        return {
            "anomaly_model": "IsolationForest (pre-trained NF-UNSW-NB15-V2)" if self._fitted else "IsolationForest (self-trained)",
            "classifier": f"RandomForest — {len(self._classes)} classes" if self._rf_model else "not loaded",
            "classes": self._classes,
            "pretrained": self._fitted,
        }

    # ── Inference ─────────────────────────────────────────────────────────────

    def _anomaly_score(self, x: "np.ndarray") -> float:
        """Return a 0-1 anomaly score (1 = very anomalous)."""
        score = float(self._iso_model.decision_function(x)[0])
        # IsolationForest: negative = anomalous → sigmoid maps to high value
        return float(1.0 / (1.0 + np.exp(score * 5)))

    def _classify(self, x: "np.ndarray") -> Tuple[str, float, List[str]]:
        """Return (attack_label, confidence, top3_labels)."""
        if self._rf_model is None:
            return "Unknown", 0.0, []

        probs = self._rf_model.predict_proba(x)[0]
        top_idx = int(np.argmax(probs))
        confidence = float(probs[top_idx])
        label = self._classes[top_idx] if top_idx < len(self._classes) else "Unknown"

        # Top-3 candidates
        top3_idx = np.argsort(probs)[::-1][:3]
        top3 = [
            f"{self._classes[i] if i < len(self._classes) else '?'} ({probs[i]:.0%})"
            for i in top3_idx if probs[i] > 0.01
        ]
        return label, confidence, top3

    def analyze_flows(
        self,
        flows: List[NetworkFlow],
        feature_extractor: FeatureExtractor,
    ) -> List[SecurityEvent]:
        if not SKLEARN_AVAILABLE or not flows:
            return []
        if len(flows) < 2:
            return []

        features_list = [feature_extractor.extract(f) for f in flows]
        X_raw = np.array([f.feature_vector for f in features_list], dtype=np.float32)

        # ── Fallback: self-train if no pre-trained model ───────────────────
        if not self._fitted:
            if len(X_raw) < 20:
                return []
            self._session_features = X_raw.tolist()
            if self._scaler is None:
                from sklearn.preprocessing import StandardScaler
                self._scaler = StandardScaler()
                self._scaler.fit(X_raw)
            self._iso_model.fit(self._scaler.transform(X_raw))
            self._fitted = True
            logger.info(f"Self-trained IsolationForest on {len(X_raw)} session flows")

        X_scaled = self._scaler.transform(X_raw)
        events: List[SecurityEvent] = []

        for i, features in enumerate(features_list):
            x = X_scaled[i:i+1]
            anomaly_score = self._anomaly_score(x)

            if anomaly_score < ANOMALY_THRESHOLD:
                continue

            flow = flows[i]
            label, confidence, top3 = self._classify(x)

            # Suppress benign classifications
            if label == "Benign" and confidence > 0.85:
                continue

            # Determine severity and MITRE mapping
            is_classified = (
                self._rf_model is not None
                and label != "Benign"
                and label != "Unknown"
                and confidence >= CLASSIFIER_MIN_CONF
            )

            if is_classified:
                severity = _ATTACK_SEVERITY.get(label, Severity.MEDIUM)
                mitre_tech, mitre_id = _ATTACK_MITRE.get(label, (None, None))
                detection_name = f"ML: {label}"
                description = (
                    f"RandomForest classifier identified this flow as {label} "
                    f"with {confidence:.0%} confidence. "
                    f"Anomaly score: {anomaly_score:.2f}."
                )
                source = DetectionSource.ML_ANOMALY
            else:
                severity = Severity.HIGH if anomaly_score > 0.85 else Severity.MEDIUM
                mitre_tech, mitre_id = None, None
                detection_name = "ML Anomaly"
                description = (
                    f"IsolationForest flagged this flow as anomalous "
                    f"(score: {anomaly_score:.2f}). Pattern does not match known baselines."
                )
                source = DetectionSource.ML_ANOMALY

            # Build feature contribution evidence
            evidence = []
            x_raw_row = X_raw[i]
            for j, fname in enumerate(FEATURE_NAMES):
                val = float(x_raw_row[j])
                if val != 0:
                    evidence.append({"feature": fname, "value": val})
            evidence = sorted(evidence, key=lambda e: abs(e["value"]), reverse=True)[:6]

            events.append(SecurityEvent(
                timestamp=flow.end_time,
                source_ip=flow.src_ip,
                destination_ip=flow.dst_ip,
                source_port=flow.src_port,
                destination_port=flow.dst_port,
                detection=detection_name,
                severity=severity,
                confidence=int(confidence * 100) if is_classified else int(anomaly_score * 100),
                risk_score=int(anomaly_score * 100),
                description=description,
                evidence=evidence,
                mitre_technique=mitre_tech,
                mitre_id=mitre_id,
                detection_source=source,
                anomaly_score=anomaly_score,
                ml_label=label if is_classified else None,
                ml_confidence=confidence if is_classified else None,
                flow_ids=[flow.flow_id],
            ))

        return events

    # ── Backward-compat alias ─────────────────────────────────────────────────
    def save_model(self, path: str):
        pass  # Models managed by train.py

    def load_model(self, path: str):
        self._load_pretrained()


# Keep old name working so detection/engine.py import doesn't break
AnomalyDetector = TwoStageDetector
