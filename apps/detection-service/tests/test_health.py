import os

from fastapi.testclient import TestClient

os.environ.update(
    {
        "KAFKA_BOOTSTRAP_SERVERS": "kafka:9092",
        "KAFKA_CLIENT_ID": "test",
        "KAFKA_CONSUMER_GROUP": "test",
        "SENTINEL_DETECTION_CONSUMER_ENABLED": "false",
    }
)
import pytest
from pydantic import ValidationError

from detection_service.config import get_settings
from detection_service.main import app

client = TestClient(app)


def test_liveness() -> None:
    assert client.get("/health/live").status_code == 200


def test_readiness_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("detection_service.main.check_kafka", lambda settings: "UP")
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json()["dependencies"] == {
        "kafka": "UP",
        "consumer": "DISABLED",
    }


def test_readiness_returns_503_when_kafka_is_down(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("detection_service.main.check_kafka", lambda settings: "DOWN")
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json() == {
        "status": "DOWN",
        "service": "detection-service",
        "dependencies": {"kafka": "DOWN", "consumer": "DISABLED"},
    }


def test_consumer_failure_degrades_readiness_but_not_liveness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FailedWorker:
        @staticmethod
        def health_status() -> str:
            return "DOWN"

    monkeypatch.setenv("SENTINEL_DETECTION_CONSUMER_ENABLED", "true")
    monkeypatch.setattr("detection_service.main.check_kafka", lambda settings: "UP")
    monkeypatch.setattr(app.state, "detection_consumer", FailedWorker(), raising=False)
    get_settings.cache_clear()
    assert client.get("/health/live").status_code == 200
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["dependencies"] == {"kafka": "UP", "consumer": "DOWN"}
    get_settings.cache_clear()


def test_missing_configuration_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KAFKA_CLIENT_ID")
    get_settings.cache_clear()
    with pytest.raises(ValidationError):
        get_settings()


def test_lifespan_active_consumer_is_ready_and_stops_cleanly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Worker:
        started = False
        stopped = False

        def start(self) -> None:
            self.started = True

        def stop(self) -> None:
            self.stopped = True

        def health_status(self) -> str:
            return "UP" if self.started and not self.stopped else "DOWN"

    worker = Worker()
    monkeypatch.setenv("SENTINEL_DETECTION_CONSUMER_ENABLED", "true")
    monkeypatch.setattr("detection_service.main.check_kafka", lambda settings: "UP")
    monkeypatch.setattr(
        "detection_service.main.DetectionConsumerWorker.build", lambda _settings: worker
    )
    get_settings.cache_clear()
    with TestClient(app) as lifespan_client:
        response = lifespan_client.get("/health/ready")
        assert response.status_code == 200
        assert response.json()["dependencies"] == {"kafka": "UP", "consumer": "UP"}
    assert worker.stopped is True
    get_settings.cache_clear()
