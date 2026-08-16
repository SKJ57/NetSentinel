from typing import List
from backend.models import SecurityEvent, Severity
from backend.processing.flow_aggregator import FlowAggregator
from backend.detection.rules import detect_port_scan, detect_brute_force, detect_syn_flood, detect_dns_anomaly, detect_exfiltration
from backend.ml.anomaly import AnomalyDetector
from backend.processing.feature_extractor import FeatureExtractor

_SEVERITY_ORDER = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}

class DetectionEngine:
    def __init__(self):
        self.anomaly_detector = AnomalyDetector()
        self.feature_extractor = FeatureExtractor()
        
    def analyze(self, aggregator: FlowAggregator) -> List[SecurityEvent]:
        events = []
        
        # Rule based
        events.extend(detect_port_scan(aggregator))
        events.extend(detect_brute_force(aggregator))
        events.extend(detect_syn_flood(aggregator))
        events.extend(detect_dns_anomaly(aggregator))
        events.extend(detect_exfiltration(aggregator))
        
        # ML Anomaly
        ml_events = self.anomaly_detector.analyze_flows(aggregator.get_flows(), self.feature_extractor)
        events.extend(ml_events)
        
        # Deduplicate
        unique_events = {}
        for ev in events:
            # simple deduplication by (src, detection)
            key = (ev.source_ip, ev.detection)
            if key not in unique_events or _SEVERITY_ORDER[unique_events[key].severity] < _SEVERITY_ORDER[ev.severity]:
                unique_events[key] = ev
                
        return list(unique_events.values())
