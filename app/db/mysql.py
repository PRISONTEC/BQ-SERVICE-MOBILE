import logging
import time
from threading import Lock

from mysql.connector import Error
from mysql.connector.errors import PoolError
from mysql.connector.pooling import MySQLConnectionPool

from app.core.config import settings

logger = logging.getLogger("app_bqs.requests")

pool: MySQLConnectionPool | None = None
pool_lock = Lock()


def create_pool() -> MySQLConnectionPool:
    return MySQLConnectionPool(
        pool_name=f"main_pool_{int(time.time() * 1000)}",
        pool_size=settings.mysql_pool_size,
        pool_reset_session=True,
        host=settings.mysql_host,
        port=settings.mysql_port,
        user=settings.mysql_user,
        password=settings.mysql_password,
        database=settings.mysql_database,
        autocommit=True,
        connection_timeout=settings.mysql_connection_timeout_seconds,
        read_timeout=settings.mysql_read_timeout_seconds,
        write_timeout=settings.mysql_write_timeout_seconds,
    )


def get_pool() -> MySQLConnectionPool:
    global pool

    if pool is None:
        with pool_lock:
            if pool is None:
                logger.info("Creando pool de conexiones MySQL")
                pool = create_pool()

    return pool


def reset_pool() -> MySQLConnectionPool:
    global pool

    with pool_lock:
        logger.warning("Recreando pool de conexiones MySQL")
        pool = create_pool()
        return pool


def get_conn(max_attempts: int = 3):
    last_error: Exception | None = None
    started_at = time.perf_counter()

    for attempt in range(1, max_attempts + 1):
        conn = None

        try:
            conn = get_pool().get_connection()

            # Si la conexión entregada por el pool quedó obsoleta, fuerza una
            # reconexión rápida antes de usarla.
            conn.ping(reconnect=True, attempts=1, delay=0)

            elapsed_ms = (time.perf_counter() - started_at) * 1000

            logger.info(
                "Conexión MySQL obtenida en intento %s/%s, %.2f ms",
                attempt,
                max_attempts,
                elapsed_ms,
            )

            return conn

        except PoolError as exc:
            last_error = exc

            logger.warning(
                "Pool sin conexiones disponibles. Intento %s/%s: %s",
                attempt,
                max_attempts,
                exc,
            )

        except Error as exc:
            last_error = exc

            logger.warning(
                "Conexión MySQL inválida. Intento %s/%s: %s",
                attempt,
                max_attempts,
                exc,
            )

            if conn is not None:
                try:
                    conn.close()
                except Error:
                    logger.exception("No se pudo liberar la conexión MySQL")

            # Al primer error de conexión, sustituimos el pool.
            reset_pool()

        if attempt < max_attempts:
            time.sleep(0.2)

    elapsed_ms = (time.perf_counter() - started_at) * 1000

    logger.error(
        "No se obtuvo conexión MySQL después de %s intentos, %.2f ms",
        max_attempts,
        elapsed_ms,
    )

    raise ConnectionError(
        "No se pudo establecer conexión con la base de datos."
    ) from last_error
