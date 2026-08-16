"""
NetSentinel — Configuration
All settings loaded from environment variables with sensible defaults.
"""

import os
from typing import Optional


class Settings:
    """Application settings. All configurable via environment variables."""

    # ── Capture ───────────────────────────────────────────────────────────
    CAPTURE_INTERFACE: str = os.getenv("NETSENTINEL_INTERFACE", "")
    CAPTURE_FILTER: str = os.getenv("NETSENTINEL_BPF_FILTER", "")

    # ── Detection Thresholds ──────────────────────────────────────────────
    # Port Scan: trigger when a source contacts >= N distinct dst ports in the window
    PORT_SCAN_THRESHOLD: int = int(os.getenv("PORT_SCAN_THRESHOLD", "15"))
    PORT_SCAN_WINDOW_SEC: int = int(os.getenv("PORT_SCAN_WINDOW", "60"))

    # SYN Flood: trigger when SYN rate exceeds N per second
    SYN_FLOOD_RATE: int = int(os.getenv("SYN_FLOOD_RATE", "20"))
    SYN_FLOOD_WINDOW_SEC: int = int(os.getenv("SYN_FLOOD_WINDOW", "10"))

    # Brute Force: trigger when >= N connection attempts to auth services
    BRUTE_FORCE_THRESHOLD: int = int(os.getenv("BRUTE_FORCE_THRESHOLD", "10"))
    BRUTE_FORCE_WINDOW_SEC: int = int(os.getenv("BRUTE_FORCE_WINDOW", "120"))
    AUTH_PORTS: list = [22, 23, 3389, 21]

    # DNS Anomaly: trigger when DNS query rate exceeds N in window
    DNS_ANOMALY_THRESHOLD: int = int(os.getenv("DNS_ANOMALY_THRESHOLD", "50"))
    DNS_ANOMALY_WINDOW_SEC: int = int(os.getenv("DNS_ANOMALY_WINDOW", "60"))
    DNS_QUERY_LENGTH_THRESHOLD: int = int(os.getenv("DNS_QUERY_LENGTH", "50"))

    # Exfiltration: trigger when outbound bytes exceed N
    # 200 KB suits the demo PCAP; for live capture use 50 MB or set via env
    EXFILTRATION_BYTES_THRESHOLD: int = int(
        os.getenv("EXFILTRATION_BYTES", str(50 * 1024 * 1024))  # 50 MB default
    )
    EXFILTRATION_WINDOW_SEC: int = int(os.getenv("EXFILTRATION_WINDOW", "300"))

    # ── Flow Aggregation ──────────────────────────────────────────────────
    FLOW_TIMEOUT_SEC: int = int(os.getenv("FLOW_TIMEOUT", "120"))
    FLOW_IDLE_TIMEOUT_SEC: int = int(os.getenv("FLOW_IDLE_TIMEOUT", "30"))

    # ── Event Correlation ─────────────────────────────────────────────────
    CORRELATION_WINDOW_SEC: int = int(os.getenv("CORRELATION_WINDOW", "300"))
    MIN_EVENTS_FOR_INCIDENT: int = int(os.getenv("MIN_EVENTS_INCIDENT", "2"))

    # ── ML Model ──────────────────────────────────────────────────────────
    ML_MODEL_PATH: str = os.getenv("ML_MODEL_PATH", "models/anomaly_model.joblib")
    ML_ANOMALY_THRESHOLD: float = float(os.getenv("ML_ANOMALY_THRESHOLD", "0.65"))
    ML_CONTAMINATION: float = float(os.getenv("ML_CONTAMINATION", "0.1"))

    # ── AI Analyst ────────────────────────────────────────────────────────
    AI_PROVIDER: str = os.getenv("AI_PROVIDER", "openai")  # openai | gemini
    AI_API_KEY: Optional[str] = os.getenv("AI_API_KEY")
    AI_MODEL: str = os.getenv("AI_MODEL", "gpt-4o-mini")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")

    # ── API Server ────────────────────────────────────────────────────────
    API_HOST: str = os.getenv("API_HOST", "0.0.0.0")
    API_PORT: int = int(os.getenv("API_PORT", "8000"))
    CORS_ORIGINS: list = os.getenv(
        "CORS_ORIGINS", "http://localhost:5173,http://localhost:3000"
    ).split(",")

    # ── Paths ─────────────────────────────────────────────────────────────
    DEMO_PCAP_PATH: str = os.getenv("DEMO_PCAP_PATH", "demo/sample_traffic.pcap")
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")


settings = Settings()
