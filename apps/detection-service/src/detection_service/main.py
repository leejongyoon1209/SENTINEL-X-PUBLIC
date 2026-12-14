import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from .config import get_settings
from .health import check_kafka
from .kafka import DetectionConsumerWorker


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    worker: DetectionConsumerWorker | None = None
    try:
        if settings.detection_consumer_enabled:
            worker = DetectionConsumerWorker.build(settings)
            worker.start()
            application.state.detection_consumer = worker
        yield
    finally:
        if worker is not None:
            await asyncio.to_thread(worker.stop)


app = FastAPI(
    title="SENTINEL-X Detection Service",
    version="0.1.0",
    lifespan=lifespan,
)


@app.get("/health/live")
def live() -> dict[str, str]:
    return {"status": "UP", "service": "detection-service", "version": "0.1.0"}


@app.get("/health/ready")
async def ready() -> JSONResponse:
    settings = get_settings()
    kafka = await asyncio.to_thread(check_kafka, settings)
    worker = getattr(app.state, "detection_consumer", None)
    consumer = (
        "DISABLED"
        if not settings.detection_consumer_enabled
        else worker.health_status()
        if worker is not None
        else "DOWN"
    )
    status = (
        "UP"
        if kafka == "UP" and consumer in {"UP", "DISABLED"}
        else "DOWN"
    )
    return JSONResponse(
        status_code=200 if status == "UP" else 503,
        content={
            "status": status,
            "service": "detection-service",
            "dependencies": {"kafka": kafka, "consumer": consumer},
        },
    )
