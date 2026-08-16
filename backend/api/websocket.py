"""
NetSentinel — WebSocket for real-time dashboard updates.
Pushes live pipeline metrics every 2 seconds.
"""

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
import asyncio
import json

router = APIRouter()

active_connections: list[WebSocket] = []


@router.websocket("/ws/live")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_connections.append(websocket)
    try:
        while True:
            await asyncio.sleep(2)

            pipeline = websocket.app.state.pipeline
            events = pipeline.events
            incidents = pipeline.incidents

            update = {
                "metrics": {
                    "total_packets": pipeline.total_packets,
                    "total_bytes": pipeline.total_bytes,
                    "unique_hosts": pipeline.unique_hosts,
                    "active_alerts": len(events),
                    "critical_alerts": sum(1 for e in events if e.severity.value == "CRITICAL"),
                    "total_incidents": len(incidents),
                    "anomalies_detected": pipeline.anomalies_detected,
                    "capture_status": pipeline.capture_status.value,
                },
                "new_alert_count": len(events),
            }

            await websocket.send_text(json.dumps(update))
    except WebSocketDisconnect:
        if websocket in active_connections:
            active_connections.remove(websocket)
    except Exception:
        if websocket in active_connections:
            active_connections.remove(websocket)
