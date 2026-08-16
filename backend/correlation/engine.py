from typing import List, Dict, Set, Any
from datetime import datetime, timedelta
from backend.models import SecurityEvent, Incident, Severity, DetectionSource
from backend.config import settings

class CorrelationEngine:
    def __init__(self):
        self.events: List[SecurityEvent] = []

    def add_events(self, events: List[SecurityEvent]):
        self.events.extend(events)

    def correlate(self) -> List[Incident]:
        incidents: List[Incident] = []
        
        # Group by source_ip
        grouped_events: Dict[str, List[SecurityEvent]] = {}
        for event in self.events:
            grouped_events.setdefault(event.source_ip, []).append(event)
            
        for source_ip, evts in grouped_events.items():
            # Sort by timestamp
            evts.sort(key=lambda x: x.timestamp)
            
            # Simple clustering logic
            clusters = []
            current_cluster = []
            for evt in evts:
                if not current_cluster:
                    current_cluster.append(evt)
                else:
                    if (evt.timestamp - current_cluster[0].timestamp).total_seconds() <= settings.CORRELATION_WINDOW_SEC:
                        current_cluster.append(evt)
                    else:
                        clusters.append(current_cluster)
                        current_cluster = [evt]
            if current_cluster:
                clusters.append(current_cluster)
                
            for cluster in clusters:
                # If only ML anomaly events and no rule events, still create incident
                if (len(cluster) >= settings.MIN_EVENTS_FOR_INCIDENT 
                    or any(e.severity in (Severity.HIGH, Severity.CRITICAL) for e in cluster)
                    or (len(cluster) >= 1 and all(e.detection_source == DetectionSource.ML_ANOMALY for e in cluster))):
                    incidents.append(self._create_incident(source_ip, cluster))
                    
        return incidents

    def _create_incident(self, source_ip: str, cluster: List[SecurityEvent]) -> Incident:
        # Detection mapping to attack stages
        stage_mapping = {
            'Port Scan': 'Reconnaissance',
            'Brute Force': 'Credential Attack',
            'Possible brute-force': 'Credential Attack',
            'SYN Flood': 'Denial of Service',
            'DNS Anomaly': 'Suspicious Communication',
            'Suspicious DNS': 'Suspicious Communication',
            'Data Exfiltration': 'Possible Exfiltration',
            'Exfiltration': 'Possible Exfiltration',
            'Large Outbound': 'Possible Exfiltration',
            'ML Anomaly': 'Anomalous Behavior'
        }
        
        attack_chain = []
        mitre_techniques = {}
        affected_hosts = set([source_ip])
        max_severity = Severity.LOW
        max_risk_score = 0
        weighted_conf_sum = 0
        
        has_rule_events = False
        
        for evt in cluster:
            stage = stage_mapping.get(evt.detection, 'Unknown Activity')
            if stage not in attack_chain:
                attack_chain.append(stage)
                
            if evt.destination_ip:
                affected_hosts.add(evt.destination_ip)
                
            if evt.mitre_technique and evt.mitre_id:
                mitre_techniques[evt.mitre_id] = evt.mitre_technique
                
            severity_order = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}
            if severity_order[evt.severity] > severity_order.get(max_severity, 0):
                max_severity = evt.severity
                
            if evt.risk_score > max_risk_score:
                max_risk_score = evt.risk_score
                
            weighted_conf_sum += evt.confidence
            
            if evt.detection_source == DetectionSource.RULE:
                has_rule_events = True
                
        # Incident risk score
        incident_risk_score = min(100, max_risk_score + 5 * (len(cluster) - 1))
        
        # Incident confidence
        avg_confidence = int(weighted_conf_sum / len(cluster)) if cluster else 0
        if not has_rule_events:
            avg_confidence = min(avg_confidence, 50)  # Lower confidence if only ML
            
        mitre_list = [{"id": k, "technique": v} for k, v in mitre_techniques.items()]
        
        recommended_actions = []
        if 'Reconnaissance' in attack_chain:
            recommended_actions.append('Review firewall rules, check for unauthorized scanning tools')
        if 'Credential Attack' in attack_chain:
            recommended_actions.append('Reset affected credentials, enable MFA, review auth logs')
        if 'Denial of Service' in attack_chain:
            recommended_actions.append('Enable rate limiting, activate DDoS mitigation')
        if 'Suspicious Communication' in attack_chain:
            recommended_actions.append('Inspect DNS logs, check for tunneling tools, review DNS policy')
        if 'Possible Exfiltration' in attack_chain:
            recommended_actions.append('Isolate affected host, review data access logs, check for unauthorized transfers')
            
        recommended_actions.append('Capture additional network traffic for forensic analysis')
        
        title = f"Multi-stage attack on {source_ip}" if len(attack_chain) > 1 else f"Suspicious activity on {source_ip}"
        
        return Incident(
            created_at=cluster[0].timestamp,
            updated_at=cluster[-1].timestamp,
            severity=max_severity,
            risk_score=incident_risk_score,
            confidence=avg_confidence,
            title=title,
            description=f"Correlated {len(cluster)} events on host {source_ip}.",
            attack_chain=attack_chain,
            events=cluster,
            affected_hosts=list(affected_hosts),
            mitre_techniques=mitre_list,
            recommended_actions=recommended_actions
        )
