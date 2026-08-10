import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager
from logging.handlers import RotatingFileHandler
from typing import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.core.redis_stream_consumer import redis_stream_consumer
from app.core.config import settings
from app.core.websocket_client import websocket_client
from app.core.config import settings
from app.db.redis import close_redis, get_redis

from app.modules.auth.router import router as auth_router
from app.modules.bloqueo.router import router as bloqueo_router

REQUEST_LOG_DIR = settings.log_file
REQUEST_LOG_FILE = os.path.join(
    REQUEST_LOG_DIR,
    "bq-mobile.log",
)


def setup_request_logger() -> logging.Logger:
    logger = logging.getLogger("app_bqs.requests")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    try:
        os.makedirs(
            REQUEST_LOG_DIR,
            exist_ok=True,
        )

        handler = RotatingFileHandler(
            REQUEST_LOG_FILE,
            maxBytes=10 * 1024 * 1024,
            backupCount=5,
        )

    except OSError:
        handler = logging.StreamHandler()

    handler.setFormatter(formatter)
    logger.addHandler(handler)

    return logger


request_logger = setup_request_logger()


# Ejecuta al inicio y entrega la ejecucion al contexto de la aplicacion (fastapi),
# luego de que se ejecute el yield, se ejecuta el finally
@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    websocket_task: asyncio.Task | None = None
    tasks: list[asyncio.Task] = []

    try:
        redis = get_redis()
        await redis.ping()

        request_logger.info("Redis conectado")

        tasks.append(
            asyncio.create_task(
                websocket_client(),
                name="remote-websocket-client",
            )
        )

        tasks.append(
            asyncio.create_task(
                redis_stream_consumer(),
                name="redis-stream-consumer",
            )
        )

        request_logger.info("Cliente WebSocket iniciado")

        yield

    except Exception:
        request_logger.exception("Error durante el inicio de la aplicación")
        raise

    finally:
        request_logger.info("Deteniendo procesos continuos")

        for task in tasks:
            task.cancel()

        results = await asyncio.gather(
            *tasks,
            return_exceptions=True,
        )

        for task, result in zip(tasks, results):
            if isinstance(result, Exception) and not isinstance(
                result,
                asyncio.CancelledError,
            ):
                request_logger.error(
                    "La tarea %s terminó con error: %s",
                    task.get_name(),
                    result,
                )

        await close_redis()
        request_logger.info("Redis cerrado")


app = FastAPI(
    title="App BQ",
    version="1.0.0",
    lifespan=lifespan,
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = time.perf_counter()
    status_code = 500
    client_host = request.client.host if request.client else "-"

    request_logger.info(
        "%s %s %s started",
        client_host,
        request.method,
        request.url.path,
    )

    try:
        response = await call_next(request)
        status_code = response.status_code
        return response

    except Exception:
        request_logger.exception(
            "Error procesando %s %s",
            request.method,
            request.url.path,
        )
        raise

    finally:
        duration_ms = (time.perf_counter() - start_time) * 1000

        request_logger.info(
            "%s %s %s %s %.2fms",
            client_host,
            request.method,
            request.url.path,
            status_code,
            duration_ms,
        )


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "app-bq-mobile",
    }


app.include_router(auth_router)
app.include_router(bloqueo_router)
