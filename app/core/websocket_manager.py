# app/core/websocket_manager.py

import asyncio
import logging
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger("app_bqs.requests")


class WebSocketManager:
    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()

        async with self._lock:
            self._connections.add(websocket)

        logger.info(
            "Cliente conectado. Total: %s",
            len(self._connections),
        )

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(websocket)

        logger.info(
            "Cliente desconectado. Total: %s",
            len(self._connections),
        )

    async def send_json(
        self,
        websocket: WebSocket,
        data: Any,
    ) -> None:
        await websocket.send_json(data)

    async def broadcast(self, data: Any) -> None:
        async with self._lock:
            connections = list(self._connections)

        disconnected: list[WebSocket] = []

        for websocket in connections:
            try:
                await websocket.send_json(data)
            except Exception:
                disconnected.append(websocket)

        for websocket in disconnected:
            await self.disconnect(websocket)


websocket_manager = WebSocketManager()
