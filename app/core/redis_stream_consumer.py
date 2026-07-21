import asyncio
import json
import logging

from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError

from app.core.websocket_manager import websocket_manager
from app.db.redis import get_redis_stream

logger = logging.getLogger("app_bqs.requests")

STREAM_KEY = "bq:events"


async def redis_stream_consumer() -> None:
    redis = get_redis_stream()
    last_id = "$"

    logger.info(
        "Escuchando Redis Stream %s desde eventos nuevos",
        STREAM_KEY,
    )

    while True:
        try:
            response = await redis.xread(
                streams={STREAM_KEY: last_id},
                count=100,
                block=5000,
            )

            if not response:
                continue

            for _, messages in response:
                for message_id, fields in messages:
                    last_id = message_id

                    raw_payload = fields.get("payload")

                    if not raw_payload:
                        logger.warning(
                            "Evento %s sin payload",
                            message_id,
                        )
                        continue

                    try:
                        payload = json.loads(raw_payload)
                    except json.JSONDecodeError:
                        logger.warning(
                            "Evento %s contiene JSON inválido",
                            message_id,
                        )
                        continue

                    await websocket_manager.broadcast(
                        {
                            "type": "update",
                            "stream_id": message_id,
                            "data": payload,
                        }
                    )

        except asyncio.CancelledError:
            logger.info("Consumidor Redis Stream detenido")
            raise

        except RedisTimeoutError:
            logger.warning("Timeout temporal leyendo Redis Stream; reintentando")
            await asyncio.sleep(1)

        except RedisConnectionError:
            logger.exception("Redis no está disponible; reintentando conexión")
            await asyncio.sleep(2)

        except Exception:
            logger.exception("Error inesperado consumiendo Redis Stream")
            await asyncio.sleep(2)
