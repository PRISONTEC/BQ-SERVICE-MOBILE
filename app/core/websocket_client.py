import asyncio
import json
import logging

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed

from app.core.helpers.tools import flatten_payload, normalize_redis_value
from app.db.redis import get_redis

logger = logging.getLogger("app_bqs.requests")

WEBSOCKET_URL = "ws://190.187.248.85:8765/monitorBQ"
WEBSOCKET_PASSWORD = "prisontec:$t3l3ph0ny$"

STREAM_KEY = "bq:events"
STATE_PREFIX = "bq:state"
STATE_INDEX_KEY = "bq:state:index"


async def process_message(message: str | bytes) -> None:
    if isinstance(message, bytes):
        message = message.decode(
            "utf-8",
            errors="replace",
        )

    try:
        payload = json.loads(message)
    except json.JSONDecodeError:
        logger.warning(
            "Mensaje WebSocket inválido: %s",
            message,
        )
        return

    modules = flatten_payload(payload)

    if not modules:
        logger.warning("Mensaje recibido sin módulos válidos")
        return

    redis = get_redis()
    pipeline = redis.pipeline(transaction=False)

    valid_modules = 0

    for module in modules:
        id_inventario = module.get("idInventario")

        if id_inventario is None:
            logger.warning(
                "Registro ignorado porque no tiene idInventario: %s",
                module,
            )
            continue

        state_key = f"{STATE_PREFIX}:{id_inventario}"

        normalized_module = {
            key: normalize_redis_value(value) for key, value in module.items()
        }

        # 1. Actualiza el estado actual del módulo.
        pipeline.hset(
            state_key,
            mapping=normalized_module,
        )

        # Mantiene un índice de todos los equipos existentes.
        pipeline.sadd(
            STATE_INDEX_KEY,
            str(id_inventario),
        )

        # Opcional: expira si deja de reportar durante mucho tiempo.
        pipeline.expire(
            state_key,
            60 * 60 * 24,
        )

        # 2. Publica la actualización en el Stream.
        pipeline.xadd(
            STREAM_KEY,
            {
                "idInventario": str(id_inventario),
                "prefijoPenal": str(module.get("prefijoPenal", "")),
                "mid": str(module.get("mid", "")),
                "tramaInt": str(module.get("tramaInt", "")),
                "fechaHoraReporte": str(module.get("fechaHoraReporte", "")),
                "payload": json.dumps(
                    module,
                    ensure_ascii=False,
                    separators=(",", ":"),
                ),
            },
            maxlen=100_000,
            approximate=True,
        )

        valid_modules += 1

    if valid_modules == 0:
        return

    await pipeline.execute()


async def websocket_client() -> None:
    retry_delay = 1

    while True:
        try:
            logger.info(
                "Conectando al servidor WebSocket: %s",
                WEBSOCKET_URL,
            )

            async with connect(
                WEBSOCKET_URL,
                open_timeout=10,
                ping_interval=20,
                ping_timeout=20,
                close_timeout=5,
            ) as websocket:
                logger.info("Cliente WebSocket conectado")

                # Primer mensaje que espera el servidor
                await websocket.send(WEBSOCKET_PASSWORD)

                logger.info("Password de conexión enviado")

                retry_delay = 1

                async for message in websocket:

                    if "estadisticasPasadas" in message:  # type: ignore
                        logger.info(
                            "Mensaje de estadisticasPasadas recibido, ignorando"
                        )
                        continue

                    await process_message(message)

        except ConnectionClosed as exc:
            logger.warning(
                "WebSocket desconectado. Código: %s, motivo: %s",
                exc.code,
                exc.reason,
            )

        except OSError as exc:
            logger.warning(
                "No se pudo conectar al servidor WebSocket: %s",
                exc,
            )

        except asyncio.CancelledError:
            logger.info("Cliente WebSocket detenido")
            raise

        except Exception:
            logger.exception("Error inesperado en el cliente WebSocket")

        logger.info(
            "Reintentando conexión WebSocket en %s segundos",
            retry_delay,
        )

        await asyncio.sleep(retry_delay)

        retry_delay = min(retry_delay * 2, 30)
