import json
import threading
import time
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from feature_service.kafka import FeatureConsumerWorker, FeatureSnapshotPublisher
from feature_service.processor import AuthenticationFeatureProcessor

from .support import ReferenceStateStore, authentication_event, settings


class FakeMessage:
    def __init__(self, value: bytes) -> None:
        self._value = value

    def value(self) -> bytes:
        return self._value

    def offset(self) -> int:
        return 7

    def topic(self) -> str:
        return "sentinel.app.security"

    def partition(self) -> int:
        return 0


class FakeConsumer:
    def __init__(self) -> None:
        self.commits = 0
        self.seeks = 0

    def commit(self, **_kwargs: object) -> None:
        self.commits += 1

    def seek(self, _partition: object) -> None:
        self.seeks += 1

    def assignment(self) -> list[object]:
        return [object()]

    def subscribe(self, _topics: list[str]) -> None: ...

    def poll(self, _timeout: float = 0.0) -> None:
        return None

    def close(self) -> None: ...


class LifecycleConsumer(FakeConsumer):
    def __init__(
        self, *, failure: Exception | None = None, first_message: object | None = None
    ) -> None:
        super().__init__()
        self.failure = failure
        self.first_message = first_message
        self.polled = threading.Event()
        self.closed = False

    def poll(self, _timeout: float = 0.0) -> Any:
        self.polled.set()
        if self.failure is not None:
            raise self.failure
        if self.first_message is not None:
            message, self.first_message = self.first_message, None
            return message
        time.sleep(0.001)
        return None

    def close(self) -> None:
        self.closed = True


class StartupFailingConsumer(FakeConsumer):
    def subscribe(self, _topics: list[str]) -> None:
        raise RuntimeError("test-only subscription failure")


class UnassignedConsumer(LifecycleConsumer):
    def assignment(self) -> list[object]:
        return []


class TransientKafkaErrorMessage:
    class Error:
        @staticmethod
        def code() -> int:
            return -187

    @staticmethod
    def error() -> "TransientKafkaErrorMessage.Error":
        return TransientKafkaErrorMessage.Error()


class FakePublisher:
    def __init__(self, failure: Exception | None = None) -> None:
        self.failure = failure
        self.snapshots: list[object] = []

    def publish(self, snapshot: object) -> None:
        if self.failure is not None:
            raise self.failure
        self.snapshots.append(snapshot)

    def close(self) -> None: ...


class FailingStateStore(ReferenceStateStore):
    def aggregate(self, *_args: object, **_kwargs: object) -> Any:
        raise RedisConnectionError("test-only Redis failure")


def worker(
    state: ReferenceStateStore, publisher: FakePublisher, consumer: FakeConsumer
) -> FeatureConsumerWorker:
    configured = settings(kafka_retry_backoff_seconds=0.001)
    processor = AuthenticationFeatureProcessor(configured, state)
    return FeatureConsumerWorker(
        configured,
        processor,
        cast(Any, publisher),
        cast(Any, consumer),
    )


def wait_until(predicate: Any, timeout: float = 1.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.005)
    raise AssertionError("condition was not reached")


def test_consumer_lifecycle_is_operational_then_stops_without_false_failure() -> None:
    consumer = LifecycleConsumer()
    subject = worker(ReferenceStateStore(), FakePublisher(), consumer)
    subject.start()
    wait_until(lambda: subject.health_status() == "UP")
    subject.stop()
    assert subject.health_status() == "DOWN"
    assert subject.fatal_exception_class is None
    assert consumer.closed is True


def test_unexpected_consumer_exception_is_captured() -> None:
    subject = worker(
        ReferenceStateStore(),
        FakePublisher(),
        LifecycleConsumer(failure=RuntimeError("boom")),
    )
    subject.start()
    wait_until(lambda: subject.fatal_exception_class is not None)
    assert subject.health_status() == "DOWN"
    assert subject.fatal_exception_class == "RuntimeError"
    subject.stop()


def test_consumer_loop_clean_exit_is_unexpected() -> None:
    subject = worker(ReferenceStateStore(), FakePublisher(), LifecycleConsumer())
    subject._consume_loop = lambda: None  # type: ignore[method-assign]
    subject.start()
    wait_until(lambda: subject.fatal_exception_class is not None)
    assert subject.health_status() == "DOWN"
    assert subject.fatal_exception_class == "UnexpectedConsumerTermination"
    subject.stop()


def test_startup_failure_never_reports_operational() -> None:
    subject = worker(
        ReferenceStateStore(), FakePublisher(), cast(Any, StartupFailingConsumer())
    )
    with pytest.raises(RuntimeError, match="subscription failure"):
        subject.start()
    assert subject.health_status() == "DOWN"
    assert subject.fatal_exception_class == "RuntimeError"


def test_transient_kafka_error_keeps_consumer_operational() -> None:
    consumer = LifecycleConsumer(first_message=TransientKafkaErrorMessage())
    subject = worker(ReferenceStateStore(), FakePublisher(), consumer)
    subject.start()
    assert consumer.polled.wait(timeout=1.0)
    assert subject.health_status() == "UP"
    assert subject.fatal_exception_class is None
    subject.stop()


def test_live_poll_loop_without_partition_assignment_is_not_operational() -> None:
    consumer = UnassignedConsumer()
    subject = worker(ReferenceStateStore(), FakePublisher(), consumer)
    subject.start()
    assert consumer.polled.wait(timeout=1.0)
    assert subject.health_status() == "DOWN"
    assert subject.fatal_exception_class is None
    subject.stop()


def test_publish_failure_does_not_commit_and_seeks_for_retry() -> None:
    consumer = FakeConsumer()
    subject = worker(ReferenceStateStore(), FakePublisher(RuntimeError("publish failed")), consumer)
    raw = authentication_event(sequence=1, occurred_at=datetime.now(UTC))
    subject._handle(cast(Any, FakeMessage(json.dumps(raw).encode())))
    assert consumer.commits == 0
    assert consumer.seeks == 1


def test_redis_failure_does_not_publish_or_commit() -> None:
    consumer = FakeConsumer()
    publisher = FakePublisher()
    subject = worker(FailingStateStore(), publisher, consumer)
    raw = authentication_event(sequence=2, occurred_at=datetime.now(UTC))
    subject._handle(cast(Any, FakeMessage(json.dumps(raw).encode())))
    assert not publisher.snapshots
    assert consumer.commits == 0
    assert consumer.seeks == 1


def test_successful_processing_publishes_before_commit() -> None:
    consumer = FakeConsumer()
    publisher = FakePublisher()
    subject = worker(ReferenceStateStore(), publisher, consumer)
    raw = authentication_event(sequence=3, occurred_at=datetime.now(UTC))
    subject._handle(cast(Any, FakeMessage(json.dumps(raw).encode())))
    assert len(publisher.snapshots) == 1
    assert consumer.commits == 1
    assert consumer.seeks == 0


def test_serialized_snapshot_excludes_sensitive_inputs() -> None:
    processor = AuthenticationFeatureProcessor(settings(), ReferenceStateStore())
    raw = authentication_event(sequence=4, occurred_at=datetime.now(UTC))
    outcome = processor.process(raw)
    assert outcome.snapshot is not None
    serialized = FeatureSnapshotPublisher.serialize(outcome.snapshot).decode()
    for sensitive in (
        "synthetic-user-1@example.test",
        "synthetic-password",
        "password_hash",
        "access_token",
        "refresh_token",
        "jwt_secret",
        "task-3-test-only-correlation-secret",
        "authorization",
        "cookie",
    ):
        assert sensitive.lower() not in serialized.lower()
