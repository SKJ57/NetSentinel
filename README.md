# NetSentinel

**AI-Powered Network Detection & Response (NDR) Platform**

NetSentinel is a real-time network security monitoring platform that captures live traffic, aggregates it into flows, runs behavioral detection rules and ML anomaly detection, correlates events into incidents, and presents everything through a modern SOC dashboard.

---

## Features

- **Live Packet Capture** — Scapy-based sniffer with per-flow aggregation
- **Demo Mode** — Replay a bundled PCAP for instant results without admin rights
- **5 Behavioral Detection Rules**
  - Port Scan (MITRE T1046)
  - Brute Force — SSH, RDP, FTP, Telnet (MITRE T1110)
  - SYN Flood / DoS (MITRE T1498)
  - DNS Anomaly / Tunneling (MITRE T1071.004)
  - Data Exfiltration — large outbound transfers (MITRE T1048)
- **ML Anomaly Detection** — IsolationForest trained on live flow features
- **Incident Correlation** — groups related events into prioritised incidents with attack chain mapping
- **AI Investigation** — GPT-4o / Gemini-powered incident summaries (bring your own key)
- **Export** — Download any session as `.pcap` (Wireshark-compatible) or `.csv`
- **Real-time Dashboard** — WebSocket-powered React frontend with live charts

---

## Architecture

```
Live Traffic / PCAP
       │
       ▼
 PacketParser (Scapy)
       │
       ▼
 FlowAggregator  ──────────────────────────────────────┐
       │                                               │
       ▼                                               ▼
DetectionEngine                               Export Buffers
 ├─ RuleEngine (5 rules)                   (raw_packets, packet_log)
 └─ AnomalyDetector (IsolationForest)
       │
       ▼
  RiskScorer
       │
       ▼
CorrelationEngine → Incidents
       │
       ▼
  AIAnalyst (GPT-4o / Gemini)
       │
       ▼
  FastAPI REST + WebSocket
       │
       ▼
  React Dashboard
```

---

## Quick Start

### Requirements

- Python 3.10+
- Node.js 18+
- Npcap (Windows) or libpcap (Linux/macOS) for live capture

### Install

```bash
# Clone
git clone https://github.com/SKJ57/NetSentinel.git
cd NetSentinel

# Backend
pip install -r requirements.txt

# Frontend
cd frontend
npm install
cd ..
```

### Run

```bash
# Terminal 1 — Backend API (port 8000)
python run.py

# Terminal 2 — Frontend dev server (port 5173)
cd frontend && npm run dev
```

Open **http://localhost:5173** and click **Load Demo** to see it in action immediately.

For live capture, click **Live Capture** (requires admin/root privileges for raw socket access).

---

## ML Training (First-time Setup)

The ML detection engine uses two pre-trained models. You need to train them once before running:

### 1. Download the dataset
Go to **[NF-UNSW-NB15-V2 on Kaggle](https://www.kaggle.com/datasets/strgenix/nf-unsw-nb15-v2)** and download `NF-UNSW-NB15-V2.parquet`.

Place it in the `datasets/` folder:
```
NetSentinel/
  datasets/
    NF-UNSW-NB15-V2.parquet
```

### 2. Run training (~3 minutes)
```bash
python -m backend.ml.train
```

This trains and saves two models to `models/`:
- `anomaly.joblib` — IsolationForest (anomaly scorer, AUC-ROC: 0.94)
- `classifier.joblib` — RandomForest (attack classifier, F1: 0.99)

### Why this dataset?
**NF-UNSW-NB15-V2** is a 2021 NetFlow-native dataset from the University of Queensland — the same flow format used by production firewalls (Cisco, Palo Alto PAN-OS). It contains 1.98M labeled flows across 10 attack categories: Exploits, Reconnaissance, DoS, Backdoor, Shellcode, Fuzzers, Worms, Analysis, Generic, and Benign.

> **Note:** If no trained models are found at startup, the system automatically falls back to self-training on live session data. The system is always functional, but pre-trained models give dramatically better results.

---

## Configuration

Copy `.env.example` to `.env` and set your values:

```env
# AI Analysis (optional — incident summaries won't work without this)
AI_PROVIDER=openai          # or: gemini
AI_API_KEY=sk-...
AI_MODEL=gpt-4o-mini

# Detection thresholds (tune for your network)
PORT_SCAN_THRESHOLD=15
BRUTE_FORCE_THRESHOLD=10
EXFILTRATION_BYTES=52428800   # 50 MB

# Capture
NETSENTINEL_INTERFACE=       # blank = default interface
```

---

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/status` | System status |
| GET | `/api/dashboard/overview` | Aggregated metrics |
| GET | `/api/alerts` | Security events (filterable) |
| GET | `/api/incidents` | Correlated incidents |
| POST | `/api/incidents/{id}/analyze` | AI incident analysis |
| POST | `/api/capture/demo` | Run demo PCAP |
| POST | `/api/capture/live` | Start live capture |
| POST | `/api/capture/stop` | Stop capture |
| GET | `/api/capture/export/pcap` | Download session as PCAP |
| GET | `/api/capture/export/csv` | Download packets as CSV |
| WS | `/ws/pipeline` | Real-time pipeline stats |

---

## License

MIT © 2026 [SKJ57](https://github.com/SKJ57)