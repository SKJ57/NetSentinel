"""
NetSentinel — FastAPI Application & Pipeline Orchestrator
Wires together all backend modules and exposes the detection pipeline.
"""

import asyncio
import logging
import os
import threading
from datetime import datetime
from typing import List, Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.config import settings
from backend.models import (
    CaptureStatus, SecurityEvent, Incident, NetworkFlow,
    DashboardOverview
)

# ── Pipeline imports ──────────────────────────────────────────────────────────
from backend.capture.replay import PCAPReplay
from backend.capture.parser import PacketParser
from backend.processing.flow_aggregator import FlowAggregator
from backend.processing.feature_extractor import FeatureExtractor
from backend.detection.engine import DetectionEngine
from backend.correlation.engine import CorrelationEngine
from backend.risk.scorer import RiskScorer
from backend.ml.anomaly import AnomalyDetector
from backend.ai.analyst import AIAnalyst

from backend.api.routes import router as api_router
from backend.api.websocket import router as ws_router

logger = logging.getLogger("netsentinel")
logging.basicConfig(level=getattr(logging, settings.LOG_LEVEL, logging.INFO))


# ── Global Pipeline State ────────────────────────────────────────────────────

class PipelineState:
    """Holds all shared state for the running detection pipeline."""

    def __init__(self):
        self.aggregator: Optional[FlowAggregator] = None
        self.detection_engine = DetectionEngine()
        self.correlation_engine = CorrelationEngine()
        self.risk_scorer = RiskScorer()
        self.ai_analyst = AIAnalyst()

        self.events: List[SecurityEvent] = []
        self.incidents: List[Incident] = []
        self.flows: List[NetworkFlow] = []

        self.capture_status: CaptureStatus = CaptureStatus.IDLE
        self.capture_start_time: Optional[datetime] = None
        self.capture_duration: float = 0.0

        # Aggregate stats
        self.total_packets: int = 0
        self.total_bytes: int = 0
        self.unique_hosts: int = 0
        self.protocol_distribution: dict = {}
        self.top_talkers: list = []
        self.top_destinations: list = []
        self.packets_timeline: list = []
        self.anomalies_detected: int = 0

        # Export buffers
        self.raw_packets: list = []        # Scapy packet objects for PCAP export
        self.packet_log: list = []         # Structured dicts for CSV export


pipeline = PipelineState()


# ── Pipeline Execution ────────────────────────────────────────────────────────

def run_pipeline(pcap_path: str):
    """
    Run the full detection pipeline on a PCAP file:
    1. Replay PCAP → parsed packets
    2. Aggregate into flows
    3. Run rule-based detection
    4. Run ML anomaly detection
    5. Score risk
    6. Correlate into incidents
    """
    global pipeline

    try:
        pipeline.capture_status = CaptureStatus.REPLAYING
        pipeline.capture_start_time = datetime.utcnow()
        pipeline.raw_packets = []
        pipeline.packet_log = []
        logger.info(f"Pipeline started: replaying {pcap_path}")

        # ── 1. PCAP Replay ───────────────────────────────────────────────
        replay = PCAPReplay(pcap_path, speed_multiplier=0)  # instant replay
        aggregator = FlowAggregator()
        pipeline.aggregator = aggregator

        # Register callbacks — feed parsed packets into aggregator,
        # and also store raw Scapy packets + structured log for export
        replay.on_packet(aggregator.add_packet)
        replay.on_raw_packet(pipeline.raw_packets.append)
        replay.on_packet(lambda pkt: pipeline.packet_log.append({
            "timestamp": pkt.timestamp.isoformat(),
            "src_ip": pkt.src_ip,
            "dst_ip": pkt.dst_ip,
            "src_port": pkt.src_port or "",
            "dst_port": pkt.dst_port or "",
            "protocol": pkt.protocol,
            "size": pkt.size,
            "flags": pkt.flags or "",
        }))
        replay.start()

        # ── 2. Finalize flows ────────────────────────────────────────────
        aggregator.finalize()
        flows = aggregator.get_flows()
        pipeline.flows = flows

        # ── 3. Populate aggregate stats ──────────────────────────────────
        pipeline.total_packets = aggregator.total_packets
        pipeline.total_bytes = aggregator.total_bytes
        pipeline.unique_hosts = len(aggregator.unique_hosts)
        pipeline.protocol_distribution = dict(aggregator.protocol_counts)

        # Top talkers (by packet count)
        src_stats = aggregator.source_stats
        talkers = sorted(
            src_stats.items(),
            key=lambda x: x[1]['packet_count'],
            reverse=True
        )[:10]
        pipeline.top_talkers = [
            {"ip": ip, "packets": s['packet_count'], "bytes": s['bytes_count']}
            for ip, s in talkers
        ]

        # Packets timeline
        timeline = sorted(aggregator.timeline.items())
        if timeline:
            base_ts = timeline[0][0]
            pipeline.packets_timeline = [
                {"time": ts - base_ts, "packets": count}
                for ts, count in timeline
            ]

        logger.info(f"Processed {aggregator.total_packets} packets, {len(flows)} flows")

        # ── 4. Rule-based + ML detection ─────────────────────────────────
        events = pipeline.detection_engine.analyze(aggregator)
        logger.info(f"Detection engine produced {len(events)} events")

        # ── 5. Risk scoring ──────────────────────────────────────────────
        for event in events:
            pipeline.risk_scorer.score_event(event)

        # Count anomalies
        pipeline.anomalies_detected = sum(
            1 for e in events if e.detection_source.value == "ML_ANOMALY"
        )

        # Store events
        pipeline.events = events

        # ── 6. Event correlation → incidents ─────────────────────────────
        pipeline.correlation_engine = CorrelationEngine()  # reset
        pipeline.correlation_engine.add_events(events)
        incidents = pipeline.correlation_engine.correlate()

        # Score incidents
        for inc in incidents:
            pipeline.risk_scorer.score_incident(inc)

        pipeline.incidents = incidents
        logger.info(f"Correlation produced {len(incidents)} incidents")

        # ── Done ─────────────────────────────────────────────────────────
        pipeline.capture_status = CaptureStatus.COMPLETED
        pipeline.capture_duration = (
            datetime.utcnow() - pipeline.capture_start_time
        ).total_seconds()
        logger.info("Pipeline completed successfully")

    except Exception as e:
        logger.error(f"Pipeline error: {e}", exc_info=True)
        pipeline.capture_status = CaptureStatus.ERROR


async def run_pipeline_async(pcap_path: str):
    """Run pipeline in executor so the API stays responsive."""
    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, run_pipeline, pcap_path)


def run_live_pipeline(interface: Optional[str] = None):
    """
    Run the full detection pipeline on live network traffic using scapy.sniff.
    """
    global pipeline
    from backend.capture.live import LiveCapture

    if pipeline.capture_status == CaptureStatus.REPLAYING or (
        hasattr(pipeline, "live_capture") and pipeline.live_capture and pipeline.live_capture.is_running
    ):
        logger.warning("Capture is already running.")
        return

    try:
        pipeline.capture_status = CaptureStatus.CAPTURING
        pipeline.capture_start_time = datetime.utcnow()
        pipeline.raw_packets = []
        pipeline.packet_log = []
        logger.info(f"Live pipeline started on interface: {interface or 'default'}")

        live = LiveCapture(interface=interface)
        aggregator = FlowAggregator()
        pipeline.aggregator = aggregator
        pipeline.live_capture = live

        live.on_packet(aggregator.add_packet)
        live.on_raw_packet(pipeline.raw_packets.append)
        live.on_packet(lambda pkt: pipeline.packet_log.append({
            "timestamp": pkt.timestamp.isoformat(),
            "src_ip": pkt.src_ip,
            "dst_ip": pkt.dst_ip,
            "src_port": pkt.src_port or "",
            "dst_port": pkt.dst_port or "",
            "protocol": pkt.protocol,
            "size": pkt.size,
            "flags": pkt.flags or "",
        }))
        live.start()

        # Background thread to periodically process flows
        def process_loop():
            while live.is_running:
                import time
                time.sleep(5)
                # Note: For production, we'd only process active/expired flows. 
                # For this demo, we run detection on all flows so far.
                
                with aggregator._lock:
                    pipeline.total_packets = aggregator.total_packets
                    pipeline.total_bytes = aggregator.total_bytes
                    pipeline.unique_hosts = len(aggregator.unique_hosts)
                    pipeline.protocol_distribution = dict(aggregator.protocol_counts)
                    src_stats = dict(aggregator.source_stats)
                    timeline = dict(aggregator.timeline)

                talkers = sorted(src_stats.items(), key=lambda x: x[1]['packet_count'], reverse=True)[:10]
                pipeline.top_talkers = [{"ip": ip, "packets": s['packet_count'], "bytes": s['bytes_count']} for ip, s in talkers]
                
                timeline_sorted = sorted(timeline.items())
                if timeline_sorted:
                    base_ts = timeline_sorted[0][0]
                    pipeline.packets_timeline = [{"time": ts - base_ts, "packets": count} for ts, count in timeline_sorted]

                events = pipeline.detection_engine.analyze(aggregator)
                for event in events:
                    pipeline.risk_scorer.score_event(event)

                pipeline.anomalies_detected = sum(1 for e in events if e.detection_source.value == "ML_ANOMALY")
                pipeline.events = events

                pipeline.correlation_engine = CorrelationEngine()
                pipeline.correlation_engine.add_events(events)
                incidents = pipeline.correlation_engine.correlate()
                
                for inc in incidents:
                    pipeline.risk_scorer.score_incident(inc)
                
                pipeline.incidents = incidents
                
                # Update duration
                pipeline.capture_duration = (datetime.utcnow() - pipeline.capture_start_time).total_seconds()

            logger.info("Live process loop stopped.")
            pipeline.capture_status = CaptureStatus.COMPLETED

        thread = threading.Thread(target=process_loop, daemon=True)
        thread.start()

    except Exception as e:
        logger.error(f"Live pipeline error: {e}", exc_info=True)
        pipeline.capture_status = CaptureStatus.ERROR


async def run_live_pipeline_async(interface: Optional[str] = None):
    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, run_live_pipeline, interface)


# ── FastAPI App ───────────────────────────────────────────────────────────────

app = FastAPI(
    title="NetSentinel API",
    description="AI-Powered Network Detection & Response Platform",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Attach pipeline state to app so routes can access it
app.state.pipeline = pipeline

app.include_router(api_router)
app.include_router(ws_router)


@app.on_event("startup")
async def startup_event():
    """Auto-run pipeline if STARTUP_PCAP env var is set."""
    startup_pcap = os.environ.get("STARTUP_PCAP")
    if startup_pcap:
        logger.info(f"Auto-starting pipeline with: {startup_pcap}")
        asyncio.create_task(run_pipeline_async(startup_pcap))
