import os

from fastapi.testclient import TestClient

os.environ.update(
    {
        "KAFKA_BOOTSTRAP_SERVERS": "kafka:9092",
        "KAFKA_CLIENT_ID": "test",
        "KAFKA_CONSUMER_GROUP": "test",
        "REDIS_HOST": "redis",
        "REDIS_PORT": "6379",
        "REDIS_PASSWORD": "test",
        "REDIS_DATABASE": "0",
        "SENTINEL_FEATURE_CONSUMER_ENABLED": "false",
    }
)
import pytest
from pydantic import ValidationError

from feature_service.config import get_settings
from feature_service.main import app

client = TestClient(app)


def test_liveness() -> None:
    assert client.get("/health/live").status_code == 200


def test_readiness_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("feature_service.main.check_kafka", lambda settings: "UP")
    monkeypatch.setattr("feature_service.main.check_redis", lambda settings: "UP")
    body = client.get("/health/ready").json()
    assert body["dependencies"] == {
        "kafka": "UP",
        "redis": "UP",
        "consumer": "DISABLED",
    }


def test_readiness_returns_503_when_redis_is_down(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("feature_service.main.check_kafka", lambda settings: "UP")
    monkeypatch.setattr("feature_service.main.check_redis", lambda settings: "DOWN")
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json() == {
        "status": "DOWN",
        "service": "feature-service",
        "dependencies": {"kafka": "UP", "redis": "DOWN", "consumer": "DISABLED"},
    }


def test_consumer_failure_degrades_readiness_but_not_liveness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FailedWorker:
        @staticmethod
        def health_status() -> str:
            return "DOWN"

    monkeypatch.setenv("SENTINEL_FEATURE_CONSUMER_ENABLED", "true")
    monkeypatch.setattr("feature_service.main.check_kafka", lambda settings: "UP")
    monkeypatch.setattr("feature_service.main.check_redis", lambda settings: "UP")
    monkeypatch.setattr(app.state, "feature_consumer", FailedWorker(), raising=False)
    get_settings.cache_clear()
    assert client.get("/health/live").status_code == 200
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["dependencies"] == {
        "kafka": "UP",
        "redis": "UP",
        "consumer": "DOWN",
    }
    get_settings.cache_clear()


def test_missing_configuration_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("REDIS_HOST")
    get_settings.cache_clear()
    with pytest.raises(ValidationError):
        get_settings()


def test_lifespan_starts_and_stops_consumer_cleanly(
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
    monkeypatch.setenv("REDIS_HOST", "redis")
    monkeypatch.setenv("SENTINEL_FEATURE_CONSUMER_ENABLED", "true")
    monkeypatch.setattr(
        "feature_service.main.FeatureConsumerWorker.build", lambda _settings: worker
    )
    monkeypatch.setattr("feature_service.main.check_kafka", lambda settings: "UP")
    monkeypatch.setattr("feature_service.main.check_redis", lambda settings: "UP")
    get_settings.cache_clear()
    with TestClient(app) as lifespan_client:
        assert lifespan_client.get("/health/live").status_code == 200
        response = lifespan_client.get("/health/ready")
        assert response.status_code == 200
        assert response.json()["dependencies"] == {
            "kafka": "UP",
            "redis": "UP",
            "consumer": "UP",
        }
        assert worker.started is True
    assert worker.stopped is True
    get_settings.cache_clear()
