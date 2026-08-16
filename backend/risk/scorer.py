from backend.models import SecurityEvent, Incident, Severity

class RiskScorer:
    def score_event(self, event: SecurityEvent) -> SecurityEvent:
        base_map = {
            Severity.LOW: 20,
            Severity.MEDIUM: 40,
            Severity.HIGH: 60,
            Severity.CRITICAL: 80
        }
        
        base = base_map.get(event.severity, 20)
        confidence_factor = (event.confidence / 100) * 15
        anomaly_factor = (event.anomaly_score or 0) * 15
        evidence_factor = min(len(event.evidence) * 3, 10)
        
        risk_score = min(100, int(base + confidence_factor + anomaly_factor + evidence_factor))
        event.risk_score = risk_score
        
        event.risk_factors = [
            {'factor': 'Base severity', 'value': base, 'description': f'{event.severity.value} severity detection'},
            {'factor': 'Confidence', 'value': round(confidence_factor, 2), 'description': f'{event.confidence}% detection confidence'},
            {'factor': 'Anomaly', 'value': round(anomaly_factor, 2), 'description': f'ML Anomaly score contribution'},
            {'factor': 'Evidence', 'value': evidence_factor, 'description': f'Evidence quantity contribution'}
        ]
        
        return event

    def score_incident(self, incident: Incident) -> Incident:
        if not incident.events:
            return incident
            
        max_event_risk = max([e.risk_score for e in incident.events])
        correlation_bonus = 5 * max(0, len(incident.events) - 1)
        mitre_bonus = 10 if len(incident.mitre_techniques) > 1 else 0
        
        incident_risk_score = min(100, max_event_risk + correlation_bonus + mitre_bonus)
        incident.risk_score = incident_risk_score
        
        return incident
