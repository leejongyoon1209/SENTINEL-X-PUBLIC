import json
import threading
import time
from typing import Any, cast

import pytest

from detection_service.detector import CredentialStuffingDetector
from detection_service.kafka import DetectionConsumerWorker, DetectionEventPublisher
from detection_service.processor import DetectionProcessor

from .support import feature_snapshot, matching_source, settings


class FakeMessage:
    def __init__(self, value: bytes) -> None:
        self._value = value

    def value(self) -> bytes:
        return self._value

    def offset(self) -> int:
        return 7

    def topic(self) -> str:
        return "sentinel.features.entity"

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
        self.detections: list[object] = []

    def publish(self, detection: object) -> None:
        if self.failure is not None:
            raise self.failure
        self.detections.append(detection)

    def close(self) -> None: ...


class FailingProcessor:
    def process(self, _raw_snapshot: object) -> None:
        raise RuntimeError("test-only rule evaluation failure")


def worker(publisher: FakePublisher, consumer: FakeConsumer) -> DetectionConsumerWorker:
    configured = settings(kafka_retry_backoff_seconds=0.001)
    return DetectionConsumerWorker(
        configured,
        DetectionProcessor(CredentialStuffingDetector(configured)),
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
    subject = worker(FakePublisher(), consumer)
    subject.start()
    wait_until(lambda: subject.health_status() == "UP")
    subject.stop()
    assert subject.health_status() == "DOWN"
    assert subject.fatal_exception_class is None
    assert consumer.closed is True


def test_unexpected_consumer_exception_is_captured() -> None:
    subject = worker(FakePublisher(), LifecycleConsumer(failure=RuntimeError("boom")))
    subject.start()
    wait_until(lambda: subject.fatal_exception_class is not None)
    assert subject.health_status() == "DOWN"
    assert subject.fatal_exception_class == "RuntimeError"
    subject.stop()


def test_consumer_loop_clean_exit_is_unexpected() -> None:
    subject = worker(FakePublisher(), LifecycleConsumer())
    subject._consume_loop = lambda: None  # type: ignore[method-assign]
    subject.start()
    wait_until(lambda: subject.fatal_exception_class is not None)
    assert subject.health_status() == "DOWN"
    assert subject.fatal_exception_class == "UnexpectedConsumerTermination"
    subject.stop()


def test_startup_failure_never_reports_operational() -> None:
    subject = worker(FakePublisher(), cast(Any, StartupFailingConsumer()))
    with pytest.raises(RuntimeError, match="subscription failure"):
        subject.start()
    assert subject.health_status() == "DOWN"
    assert subject.fatal_exception_class == "RuntimeError"


def test_transient_kafka_error_keeps_consumer_operational() -> None:
    consumer = LifecycleConsumer(first_message=TransientKafkaErrorMessage())
    subject = worker(FakePublisher(), consumer)
    subject.start()
    assert consumer.polled.wait(timeout=1.0)
    assert subject.health_status() == "UP"
    assert subject.fatal_exception_class is None
    subject.stop()


def test_live_poll_loop_without_partition_assignment_is_not_operational() -> None:
    consumer = UnassignedConsumer()
    subject = worker(FakePublisher(), consumer)
    subject.start()
    assert consumer.polled.wait(timeout=1.0)
    assert subject.health_status() == "DOWN"
    assert subject.fatal_exception_class is None
    subject.stop()


def test_positive_publishes_before_synchronous_commit() -> None:
    publisher = FakePublisher()
    consumer = FakeConsumer()
    subject = worker(publisher, consumer)
    raw = feature_snapshot(source=matching_source())
    subject._handle(cast(Any, FakeMessage(json.dumps(raw).encode())))
    assert len(publisher.detections) == 1
    assert consumer.commits == 1
    assert consumer.seeks == 0


def test_negative_and_unsupported_inputs_commit_without_publication() -> None:
    publisher = FakePublisher()
    consumer = FakeConsumer()
    subject = worker(publisher, consumer)
    negative = feature_snapshot()
    unsupported = feature_snapshot(sequence=2)
    unsupported["schema_version"] = 2
    subject._handle(cast(Any, FakeMessage(json.dumps(negative).encode())))
    subject._handle(cast(Any, FakeMessage(json.dumps(unsupported).encode())))
    assert not publisher.detections
    assert consumer.commits == 2
    assert consumer.seeks == 0


def test_publish_failure_does_not_commit_and_seeks_for_retry() -> None:
    publisher = FakePublisher(RuntimeError("test-only publication failure"))
    consumer = FakeConsumer()
    subject = worker(publisher, consumer)
    raw = feature_snapshot(source=matching_source())
    subject._handle(cast(Any, FakeMessage(json.dumps(raw).encode())))
    assert consumer.commits == 0
    assert consumer.seeks == 1


def test_rule_evaluation_failure_does_not_commit_and_seeks_for_retry() -> None:
    configured = settings(kafka_retry_backoff_seconds=0.001)
    publisher = FakePublisher()
    consumer = FakeConsumer()
    subject = DetectionConsumerWorker(
        configured,
        cast(Any, FailingProcessor()),
        cast(Any, publisher),
        cast(Any, consumer),
    )
    subject._handle(cast(Any, FakeMessage(json.dumps(feature_snapshot()).encode())))
    assert not publisher.detections
    assert consumer.commits == 0
    assert consumer.seeks == 1


def test_invalid_json_is_skipped_and_committed() -> None:
    publisher = FakePublisher()
    consumer = FakeConsumer()
    subject = worker(publisher, consumer)
    subject._handle(cast(Any, FakeMessage(b"not-json")))
    assert not publisher.detections
    assert consumer.commits == 1
    assert consumer.seeks == 0


def test_serialized_detection_excludes_sensitive_fields() -> None:
    configured = settings()
    outcome = DetectionProcessor(CredentialStuffingDetector(configured)).process(
        feature_snapshot(source=matching_source())
    )
    assert outcome.detection is not None
    serialized = DetectionEventPublisher.serialize(outcome.detection).decode()
    for sensitive in (
        "password",
        "username",
        "email",
        "access_token",
        "refresh_token",
        "authorization",
        "jwt_secret",
        "correlation_secret",
    ):
        assert sensitive not in serialized.lower()
