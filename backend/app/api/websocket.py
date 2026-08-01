# ============================================
# MalRes - WebSocket Manager
# Real-time analysis progress updates
# ============================================

import json
import asyncio
from typing import Dict, Set, Optional
from fastapi import WebSocket

from backend.app.utils.logging_config import get_logger

logger = get_logger("websocket")


class WebSocketManager:
    """
    Manages WebSocket connections for real-time analysis progress.
    
    Each analysis ID can have multiple connected clients.
    Progress updates are broadcast to all clients watching that analysis.
    """

    def __init__(self):
        # analysis_id -> set of connected WebSockets
        self._connections: Dict[int, Set[WebSocket]] = {}
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket, analysis_id: int) -> None:
        """Accept a new WebSocket connection and register it."""
        await websocket.accept()
        
        async with self._lock:
            if analysis_id not in self._connections:
                self._connections[analysis_id] = set()
            self._connections[analysis_id].add(websocket)
        
        logger.info("WebSocket connected for analysis #%d", analysis_id)

    async def disconnect(self, websocket: WebSocket, analysis_id: int) -> None:
        """Remove a WebSocket connection."""
        async with self._lock:
            if analysis_id in self._connections:
                self._connections[analysis_id].discard(websocket)
                if not self._connections[analysis_id]:
                    del self._connections[analysis_id]
        
        logger.info("WebSocket disconnected for analysis #%d", analysis_id)

    async def send_progress(
        self, 
        analysis_id: int, 
        step: str, 
        status: str, 
        message: str, 
        progress_percent: int
    ) -> None:
        """
        Broadcast progress update to all clients watching an analysis.
        
        Args:
            analysis_id: The analysis being tracked
            step: Current analysis step name
            status: "running", "completed", or "failed"
            message: Human-readable progress message
            progress_percent: 0-100 progress percentage
        """
        payload = json.dumps({
            "type": "progress",
            "analysis_id": analysis_id,
            "step": step,
            "status": status,
            "message": message,
            "progress_percent": progress_percent,
        })

        async with self._lock:
            connections = self._connections.get(analysis_id, set()).copy()

        # Send to all connected clients, removing dead connections
        dead_connections = set()
        for ws in connections:
            try:
                await ws.send_text(payload)
            except Exception:
                dead_connections.add(ws)

        # Clean up dead connections
        if dead_connections:
            async with self._lock:
                if analysis_id in self._connections:
                    self._connections[analysis_id] -= dead_connections

    async def send_complete(self, analysis_id: int, results_summary: Dict) -> None:
        """Send analysis completion notification."""
        payload = json.dumps({
            "type": "complete",
            "analysis_id": analysis_id,
            "risk_score": results_summary.get("risk_score", 0),
            "risk_level": results_summary.get("risk_level", "UNKNOWN"),
            "warnings_count": len(results_summary.get("warnings", [])),
        })

        async with self._lock:
            connections = self._connections.get(analysis_id, set()).copy()

        for ws in connections:
            try:
                await ws.send_text(payload)
            except Exception:
                pass

    def get_active_connections_count(self) -> int:
        """Get total number of active WebSocket connections."""
        return sum(len(conns) for conns in self._connections.values())


# Global WebSocket manager instance
ws_manager = WebSocketManager()
