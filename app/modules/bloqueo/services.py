import json
import logging
from typing import Any

from redis.exceptions import RedisError

from app.core.helpers.tools import normalize_redis_state
from app.db.redis import get_redis

logger = logging.getLogger("app_bqs.requests")

STATE_PREFIX = "bq:state"
STATE_INDEX_KEY = "bq:state:index"


async def get_current_snapshot() -> list[dict[str, Any]]:
    redis = get_redis()

    try:
        ids_inventario = await redis.smembers(STATE_INDEX_KEY)

        if not ids_inventario:
            logger.info(
                "No existen equipos registrados en %s",
                STATE_INDEX_KEY,
            )
            return []

        pipeline = redis.pipeline(transaction=False)

        for id_inventario in ids_inventario:
            pipeline.hgetall(f"{STATE_PREFIX}:{id_inventario}")

        states = await pipeline.execute()

    except RedisError:
        logger.exception("Error obteniendo snapshot desde Redis")
        raise

    snapshot: list[dict[str, Any]] = []

    for state in states:
        if not state:
            continue

        snapshot.append(normalize_redis_state(state))

    snapshot.sort(
        key=lambda item: (
            item.get("prefijoPenal", 0),
            item.get("idPuntoBloqueo", 0),
            item.get("mid", ""),
            item.get("tramaInt", 0),
        )
    )

    logger.info(
        "Snapshot generado con %s equipos",
        len(snapshot),
    )

    return snapshot
