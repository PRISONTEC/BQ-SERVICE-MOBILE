# app/modules/bloqueo/router.py

import logging

from fastapi import (
    APIRouter,
    Query,
    WebSocket,
    WebSocketDisconnect,
    status,
)

from app.core.websocket_manager import websocket_manager
from app.modules.auth.security import (
    ExpiredTokenError,
    InvalidTokenError,
    decode_access_token,
)
from app.modules.bloqueo.services import get_current_snapshot

logger = logging.getLogger("app_bqs.requests")

router = APIRouter(
    prefix="/service",
    tags=["Bloqueo"],
)


@router.websocket("/bloqueo/ws")
async def bloqueo_websocket(
    websocket: WebSocket,
    token: str | None = Query(default=None),
) -> None:

    if not token:
        logger.warning("Conexión WebSocket rechazada: token ausente")

        await websocket.close(
            code=status.WS_1008_POLICY_VIOLATION,
            reason="Token requerido",
        )
        return

    try:
        token_payload = decode_access_token(token)
        id_user = int(token_payload["sub"])

    except ExpiredTokenError:
        logger.warning("Conexión WebSocket rechazada: token expirado")

        await websocket.close(
            code=status.WS_1008_POLICY_VIOLATION,
            reason="Token expirado",
        )
        return

    except (InvalidTokenError, TypeError, ValueError):
        logger.warning("Conexión WebSocket rechazada: token inválido")

        await websocket.close(
            code=status.WS_1008_POLICY_VIOLATION,
            reason="Token inválido",
        )
        return

    await websocket_manager.connect(websocket)

    try:
        # Al conectarse recibe inmediatamente el último estado.
        logger.info(
            "Cliente WebSocket conectado. id_user=%s",
            id_user,
        )
        snapshot = await get_current_snapshot()

        await websocket_manager.send_json(
            websocket,
            {
                "type": "snapshot",
                "data": snapshot,
            },
        )

        # Mantiene viva la conexión y detecta desconexiones.
        while True:
            await websocket.receive_text()

    except WebSocketDisconnect:
        await websocket_manager.disconnect(websocket)

    except Exception:
        logger.exception("Error en WebSocket de bloqueos")
        await websocket_manager.disconnect(websocket)
