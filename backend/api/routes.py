"""
NetSentinel — FastAPI REST API Routes
All endpoints for the SOC dashboard, alert management, incident investigation, and AI analysis.
"""

import asyncio
import csv
import io
import tempfile
import os
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse

from backend.models import (
    DashboardOverview, SecurityEvent, Incident,
    AIAnalysisResponse, Severity, IncidentStatus, CaptureStatus
)
from backend.config import settings

router = APIRouter(prefix="/api")


def _pipeline(request: Request):
    """Access the global pipeline state."""
    return request.app.state.pipeline


# ── System Status ─────────────────────────────────────────────────────────────

@router.get("/status")
def get_status(request: Request):
    p = _pipeline(request)
    return {
        "status": "online",
        "version": "0.1.0",
        "capture_status": p.capture_status.value,
    }


# ── Dashboard Overview ────────────────────────────────────────────────────────

@router.get("/dashboard/overview", response_model=DashboardOverview)
def get_dashboard_overview(request: Request):
    p = _pipeline(request)
    events = p.events
    incidents = p.incidents

    critical = sum(1 for e in events if e.severity == Severity.CRITICAL)
    high = sum(1 for e in events if e.severity == Severity.HIGH)

    severity_dist = {}
    for e in events:
        severity_dist[e.severity.value] = severity_dist.get(e.severity.value, 0) + 1

    return DashboardOverview(
        total_packets=p.total_packets,
        total_bytes=p.total_bytes,
        unique_hosts=p.unique_hosts,
        active_alerts=len(events),
        critical_alerts=critical,
        total_incidents=len(incidents),
        anomalies_detected=p.anomalies_detected,
        packets_per_second=round(
            p.total_packets / max(1, p.capture_duration), 1
        ) if p.capture_duration else 0.0,
        bytes_per_second=round(
            p.total_bytes / max(1, p.capture_duration), 1
        ) if p.capture_duration else 0.0,
        capture_status=p.capture_status.value,
        capture_duration=p.capture_duration,
        protocol_distribution=p.protocol_distribution,
        top_talkers=p.top_talkers,
        top_destinations=p.top_talkers[:5],  # reuse for MVP
        severity_distribution=severity_dist,
    )


# ── Alerts (Security Events) ─────────────────────────────────────────────────

@router.get("/alerts", response_model=List[SecurityEvent])
def get_alerts(
    request: Request,
    severity: Optional[str] = None,
    detection: Optional[str] = None,
    source_ip: Optional[str] = None,
    limit: int = Query(100, ge=1),
    offset: int = Query(0, ge=0),
):
    events = list(_pipeline(request).events)

    if severity:
        events = [e for e in events if e.severity.value == severity.upper()]
    if detection:
        events = [e for e in events if detection.lower() in e.detection.lower()]
    if source_ip:
        events = [e for e in events if e.source_ip == source_ip]

    # Sort by timestamp descending
    events.sort(key=lambda e: e.timestamp, reverse=True)
    return events[offset : offset + limit]


@router.get("/alerts/{event_id}", response_model=SecurityEvent)
def get_alert(request: Request, event_id: str):
    for event in _pipeline(request).events:
        if event.event_id == event_id:
            return event
    raise HTTPException(status_code=404, detail="Alert not found")


# ── Incidents ─────────────────────────────────────────────────────────────────

@router.get("/incidents", response_model=List[Incident])
def get_incidents(
    request: Request,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = Query(50, ge=1),
    offset: int = Query(0, ge=0),
):
    incidents = list(_pipeline(request).incidents)

    if severity:
        incidents = [i for i in incidents if i.severity.value == severity.upper()]
    if status:
        incidents = [i for i in incidents if i.status.value == status.upper()]

    incidents.sort(key=lambda i: i.risk_score, reverse=True)
    return incidents[offset : offset + limit]


@router.get("/incidents/{incident_id}", response_model=Incident)
def get_incident(request: Request, incident_id: str):
    for inc in _pipeline(request).incidents:
        if inc.incident_id == incident_id:
            return inc
    raise HTTPException(status_code=404, detail="Incident not found")


# ── AI Analysis ───────────────────────────────────────────────────────────────

@router.post("/incidents/{incident_id}/analyze", response_model=AIAnalysisResponse)
async def analyze_incident(request: Request, incident_id: str):
    p = _pipeline(request)
    incident = next((i for i in p.incidents if i.incident_id == incident_id), None)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    response = await p.ai_analyst.analyze_incident(incident)
    incident.ai_summary = response.analysis
    return response


# ── Capture Control ───────────────────────────────────────────────────────────

@router.post("/capture/replay")
async def replay_pcap(request: Request, payload: dict):
    pcap_path = payload.get("pcap_path", "demo/sample_traffic.pcap")
    from backend.main import run_pipeline_async
    asyncio.create_task(run_pipeline_async(pcap_path))
    return {"status": "processing", "message": f"Replaying {pcap_path}"}


@router.post("/capture/demo")
async def run_demo(request: Request):
    from backend.main import run_pipeline_async, pipeline
    if pipeline.capture_status == CaptureStatus.REPLAYING:
        return {"status": "error", "message": "Capture already running"}
    asyncio.create_task(run_pipeline_async(settings.DEMO_PCAP_PATH))
    return {"status": "processing", "message": "Demo pipeline started"}


@router.post("/capture/live")
async def start_live(request: Request, payload: dict = {}):
    from backend.main import run_live_pipeline_async, pipeline
    if pipeline.capture_status == CaptureStatus.REPLAYING or (
        hasattr(pipeline, "live_capture") and pipeline.live_capture and pipeline.live_capture.is_running
    ):
        return {"status": "error", "message": "Capture already running"}
        
    interface = payload.get("interface")
    asyncio.create_task(run_live_pipeline_async(interface))
    return {"status": "processing", "message": f"Live capture started on {interface or 'default interface'}"}


@router.post("/capture/stop")
async def stop_capture(request: Request):
    from backend.main import pipeline
    if hasattr(pipeline, "live_capture") and pipeline.live_capture:
        pipeline.live_capture.stop()
        return {"status": "success", "message": "Capture stopped"}
    
    # If it's a demo PCAP replay (no stop mechanism currently implemented in PCAPReplay, but we can set status)
    pipeline.capture_status = CaptureStatus.COMPLETED
    return {"status": "success", "message": "Capture marked as stopped"}


# ── Live Traffic Data ─────────────────────────────────────────────────────────

@router.get("/traffic/live")
def get_traffic_live(request: Request):
    p = _pipeline(request)
    return {
        "protocol_distribution": p.protocol_distribution,
        "top_talkers": p.top_talkers,
        "packets_timeline": p.packets_timeline,
    }


# ── ML Model Info ─────────────────────────────────────────────────────────────

@router.get("/ml/info")
def get_ml_info(request: Request):
    """Return metadata about loaded ML models and detection breakdown."""
    p = _pipeline(request)
    engine = p.detection_engine

    # Attack label distribution from current events
    label_dist = {}
    for ev in p.events:
        if ev.ml_label:
            label_dist[ev.ml_label] = label_dist.get(ev.ml_label, 0) + 1

    model_info = {}
    if hasattr(engine, "anomaly_detector") and hasattr(engine.anomaly_detector, "model_info"):
        model_info = engine.anomaly_detector.model_info()

    return {
        "model_info": model_info,
        "ml_events_total": sum(1 for e in p.events if e.detection_source.value == "ML_ANOMALY"),
        "ml_classified": sum(1 for e in p.events if e.ml_label is not None),
        "attack_label_distribution": label_dist,
    }



# ── Export ────────────────────────────────────────────────────────────────────

@router.get("/capture/export/pcap")
def export_pcap(request: Request):
    """Download the current capture session as a .pcap file."""
    from scapy.all import wrpcap
    p = _pipeline(request)

    if not p.raw_packets:
        raise HTTPException(status_code=404, detail="No packets captured yet. Run a capture first.")

    # Write to a temp file then stream it back
    tmp = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
    tmp.close()
    try:
        wrpcap(tmp.name, p.raw_packets)
        with open(tmp.name, "rb") as f:
            data = f.read()
    finally:
        os.unlink(tmp.name)

    return StreamingResponse(
        io.BytesIO(data),
        media_type="application/vnd.tcpdump.pcap",
        headers={"Content-Disposition": "attachment; filename=netsentinel_capture.pcap"},
    )


@router.get("/capture/export/csv")
def export_csv(request: Request):
    """Download the current capture session packet log as a .csv file."""
    p = _pipeline(request)

    if not p.packet_log:
        raise HTTPException(status_code=404, detail="No packets captured yet. Run a capture first.")

    output = io.StringIO()
    fieldnames = ["timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "size", "flags"]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(p.packet_log)

    return StreamingResponse(
        io.BytesIO(output.getvalue().encode("utf-8")),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=netsentinel_packets.csv"},
    )


@router.get("/capture/export/summary")
def export_summary(request: Request):
    """Return export availability and packet counts."""
    p = _pipeline(request)
    return {
        "pcap_available": len(p.raw_packets) > 0,
        "csv_available": len(p.packet_log) > 0,
        "packet_count": len(p.packet_log),
        "capture_status": p.capture_status.value,
    }
