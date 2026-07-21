import redis.asyncio as redis

from app.core.config import settings

redis_client: redis.Redis | None = None
redis_stream_client: redis.Redis | None = None


def get_redis() -> redis.Redis:
    global redis_client

    if redis_client is None:
        redis_client = redis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_connect_timeout=5,
            socket_timeout=10,
            health_check_interval=30,
        )

    return redis_client


def get_redis_stream() -> redis.Redis:
    global redis_stream_client

    if redis_stream_client is None:
        redis_stream_client = redis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_connect_timeout=5,
            # Un XREAD bloqueante puede esperar sin que el cliente
            # lo interprete como un fallo de lectura.
            socket_timeout=None,
            health_check_interval=30,
            socket_keepalive=True,
        )

    return redis_stream_client


async def close_redis() -> None:
    global redis_client
    global redis_stream_client

    if redis_client is not None:
        await redis_client.aclose()
        redis_client = None

    if redis_stream_client is not None:
        await redis_stream_client.aclose()
        redis_stream_client = None
