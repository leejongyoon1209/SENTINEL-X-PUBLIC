import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from .config import get_settings
from .health import check_kafka, check_redis
from .kafka import FeatureConsumerWorker


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    worker: FeatureConsumerWorker | None = None
    try:
        if settings.feature_consumer_enabled:
            worker = FeatureConsumerWorker.build(settings)
            worker.start()
            application.state.feature_consumer = worker
        yield
    finally:
        if worker is not None:
            await asyncio.to_thread(worker.stop)


app = FastAPI(title="SENTINEL-X Feature Service", version="0.1.0", lifespan=lifespan)


@app.get("/health/live")
def live() -> dict[str, str]:
    return {"status": "UP", "service": "feature-service", "version": "0.1.0"}


@app.get("/health/ready")
async def ready() -> JSONResponse:
    settings = get_settings()
    kafka, redis = await asyncio.gather(
        asyncio.to_thread(check_kafka, settings),
        asyncio.to_thread(check_redis, settings),
    )
    worker = getattr(app.state, "feature_consumer", None)
    consumer = (
        "DISABLED"
        if not settings.feature_consumer_enabled
        else worker.health_status()
        if worker is not None
        else "DOWN"
    )
    dependencies = {"kafka": kafka, "redis": redis, "consumer": consumer}
    status = (
        "UP"
        if kafka == "UP" and redis == "UP" and consumer in {"UP", "DISABLED"}
        else "DOWN"
    )
    return JSONResponse(
        status_code=200 if status == "UP" else 503,
        content={"status": status, "service": "feature-service", "dependencies": dependencies},
    )
