import os
from typing import List, Tuple, Dict
from datetime import datetime
try:
    from sklearn.ensemble import IsolationForest
    import joblib
    import numpy as np
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

from backend.models import FlowFeatures, SecurityEvent, Severity, DetectionSource, NetworkFlow
from backend.processing.feature_extractor import FeatureExtractor
from backend.config import settings

class AnomalyDetector:
    def __init__(self):
        self.model = None
        self.feature_means = None
        self.feature_stds = None
        self.feature_names = None
        
        if SKLEARN_AVAILABLE:
            self.model = IsolationForest(contamination=settings.ML_CONTAMINATION, random_state=42)

    def fit(self, features_list: List[FlowFeatures]):
        if not SKLEARN_AVAILABLE or not features_list: return
        
        X = [f.feature_vector for f in features_list]
        X = np.array(X)
        self.feature_names = features_list[0].feature_names
        
        self.feature_means = np.mean(X, axis=0)
        self.feature_stds = np.std(X, axis=0)
        self.feature_stds[self.feature_stds == 0] = 1e-6
        
        self.model.fit(X)

    def predict(self, features: FlowFeatures) -> Tuple[float, List[Dict]]:
        if not SKLEARN_AVAILABLE or self.model is None or not hasattr(self.model, "offset_"):
            return 0.0, []
            
        x = np.array([features.feature_vector])
        
        score = float(self.model.decision_function(x)[0])
        anomaly_score = 1.0 - (1.0 / (1.0 + np.exp(-score)))
        
        contributions = []
        if self.feature_means is not None and self.feature_stds is not None:
            z_scores = np.abs((x[0] - self.feature_means) / self.feature_stds)
            top_indices = np.argsort(z_scores)[::-1][:5]
            
            for idx in top_indices:
                if self.feature_names and idx < len(self.feature_names):
                    contributions.append({
                        "feature": self.feature_names[idx],
                        "value": float(x[0][idx]),
                        "mean": float(self.feature_means[idx]),
                        "deviation": float(z_scores[idx])
                    })
                    
        return anomaly_score, contributions

    def analyze_flows(self, flows: List[NetworkFlow], feature_extractor: FeatureExtractor) -> List[SecurityEvent]:
        events = []
        if not SKLEARN_AVAILABLE or not flows or len(flows) < 10: return events
        
        features_list = [feature_extractor.extract(f) for f in flows]
        
        if not hasattr(self.model, "offset_"):
            self.fit(features_list)
            
        for i, features in enumerate(features_list):
            score, contributions = self.predict(features)
            
            if score > settings.ML_ANOMALY_THRESHOLD:
                severity = Severity.MEDIUM
                if score > 0.9: severity = Severity.CRITICAL
                elif score > 0.8: severity = Severity.HIGH
                
                confidence = int(score * 100)
                
                events.append(SecurityEvent(
                    timestamp=datetime.now(),
                    source_ip=flows[i].src_ip,
                    destination_ip=flows[i].dst_ip,
                    detection="ML Anomaly",
                    severity=severity,
                    confidence=confidence,
                    risk_score=confidence,
                    description="ML ANOMALY DETECTED",
                    evidence=contributions,
                    detection_source=DetectionSource.ML_ANOMALY,
                    anomaly_score=score
                ))
                
        return events

    def save_model(self, path: str):
        if SKLEARN_AVAILABLE and self.model is not None:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            joblib.dump({
                'model': self.model,
                'means': self.feature_means,
                'stds': self.feature_stds,
                'names': self.feature_names
            }, path)

    def load_model(self, path: str):
        if SKLEARN_AVAILABLE and os.path.exists(path):
            data = joblib.load(path)
            self.model = data.get('model')
            self.feature_means = data.get('means')
            self.feature_stds = data.get('stds')
            self.feature_names = data.get('names')
