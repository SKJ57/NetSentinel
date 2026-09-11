"""
NetSentinel — Core Data Models
All Pydantic models used across the detection pipeline.
"""

from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum
import uuid


# ─── Enumerations ─────────────────────────────────────────────────────────────

class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DetectionSource(str, Enum):
    RULE = "RULE"
    ML_ANOMALY = "ML_ANOMALY"
    CORRELATION = "CORRELATION"


class IncidentStatus(str, Enum):
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class CaptureStatus(str, Enum):
    IDLE = "IDLE"
    CAPTURING = "CAPTURING"
    REPLAYING = "REPLAYING"
    COMPLETED = "COMPLETED"
    ERROR = "ERROR"


# ─── ID Generators ────────────────────────────────────────────────────────────

def _evt_id() -> str:
    return f"EVT-{uuid.uuid4().hex[:8].upper()}"

def _inc_id() -> str:
    return f"INC-{uuid.uuid4().hex[:6].upper()}"

def _flow_id() -> str:
    return f"FLW-{uuid.uuid4().hex[:8].upper()}"


# ─── Network Layer Models ─────────────────────────────────────────────────────

class NetworkPacket(BaseModel):
    """A parsed network packet extracted from capture."""
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str  # TCP, UDP, ICMP, DNS, Other
    size: int
    flags: Optional[str] = None
    ttl: Optional[int] = None
    dns_query: Optional[str] = None
    dns_response_code: Optional[int] = None
    dns_query_type: Optional[str] = None
    payload_size: int = 0


class NetworkFlow(BaseModel):
    """Aggregated network flow/session between two endpoints."""
    flow_id: str = Field(default_factory=_flow_id)
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str
    start_time: datetime
    end_time: datetime
    duration: float = 0.0  # seconds
    packet_count: int = 0
    bytes_total: int = 0
    bytes_sent: int = 0        # src→dst bytes
    bytes_received: int = 0   # dst→src bytes
    in_pkts: int = 0           # src→dst packets
    out_pkts: int = 0          # dst→src packets
    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    psh_count: int = 0
    urg_count: int = 0
    packets_per_second: float = 0.0
    bytes_per_second: float = 0.0
    unique_dst_ports: int = 0
    unique_dst_ips: int = 0
    connection_success_ratio: float = 0.0
    dns_query_count: int = 0
    dns_failure_count: int = 0
    # Packet size tracking
    max_pkt_size: int = 0
    min_pkt_size: int = 65535
    # TTL tracking
    min_ttl: int = 255
    max_ttl: int = 0
    # Packet size buckets (aligned to NF-UNSW-NB15-V2)
    pkts_up_to_128: int = 0
    pkts_128_to_256: int = 0
    pkts_256_to_512: int = 0
    pkts_512_to_1024: int = 0
    pkts_1024_plus: int = 0


class FlowFeatures(BaseModel):
    """Normalized feature vector for ML input."""
    flow_id: str
    feature_vector: List[float]
    feature_names: List[str]


# ─── Detection Layer Models ───────────────────────────────────────────────────

class SecurityEvent(BaseModel):
    """A detection event/alert produced by the detection pipeline."""
    event_id: str = Field(default_factory=_evt_id)
    timestamp: datetime
    source_ip: str
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    detection: str  # "Port Scan", "SYN Flood", etc.
    severity: Severity
    confidence: int = Field(ge=0, le=100)
    risk_score: int = Field(ge=0, le=100)
    description: str
    evidence: List[Dict[str, Any]] = Field(default_factory=list)
    mitre_technique: Optional[str] = None
    mitre_id: Optional[str] = None
    detection_source: DetectionSource = DetectionSource.RULE
    anomaly_score: Optional[float] = None
    ml_label: Optional[str] = None        # e.g. "Exploits", "DoS", "Reconnaissance"
    ml_confidence: Optional[float] = None  # classifier confidence 0-1
    risk_factors: List[Dict[str, Any]] = Field(default_factory=list)
    flow_ids: List[str] = Field(default_factory=list)
    raw_data: Optional[Dict[str, Any]] = None


# ─── Incident Layer Models ────────────────────────────────────────────────────

class Incident(BaseModel):
    """Correlated incident grouping related security events."""
    incident_id: str = Field(default_factory=_inc_id)
    created_at: datetime
    updated_at: datetime
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    confidence: int = Field(ge=0, le=100)
    status: IncidentStatus = IncidentStatus.OPEN
    title: str
    description: str
    attack_chain: List[str] = Field(default_factory=list)
    events: List[SecurityEvent] = Field(default_factory=list)
    affected_hosts: List[str] = Field(default_factory=list)
    mitre_techniques: List[Dict[str, str]] = Field(default_factory=list)
    ai_summary: Optional[str] = None
    recommended_actions: List[str] = Field(default_factory=list)
    analyst_notes: Optional[str] = None


# ─── Dashboard Models ─────────────────────────────────────────────────────────

class DashboardOverview(BaseModel):
    """Dashboard summary metrics."""
    total_packets: int = 0
    total_bytes: int = 0
    unique_hosts: int = 0
    active_alerts: int = 0
    critical_alerts: int = 0
    total_incidents: int = 0
    anomalies_detected: int = 0
    packets_per_second: float = 0.0
    bytes_per_second: float = 0.0
    capture_status: str = "IDLE"
    capture_duration: float = 0.0
    protocol_distribution: Dict[str, int] = Field(default_factory=dict)
    top_talkers: List[Dict[str, Any]] = Field(default_factory=list)
    top_destinations: List[Dict[str, Any]] = Field(default_factory=list)
    severity_distribution: Dict[str, int] = Field(default_factory=dict)


# ─── AI Analyst Models ────────────────────────────────────────────────────────

class AIAnalysisRequest(BaseModel):
    """Request for AI incident analysis."""
    incident_id: str
    analysis_type: str = "full"  # full, summary, recommendations


class AIAnalysisResponse(BaseModel):
    """Response from AI analyst."""
    incident_id: str
    analysis: str
    confidence_note: str
    generated_at: datetime
    model_used: str = "configured_llm"
