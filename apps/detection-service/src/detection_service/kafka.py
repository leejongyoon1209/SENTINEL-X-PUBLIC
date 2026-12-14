import json
import logging
import threading
import time
from collections.abc import Callable
from typing import Any, Protocol, cast

from confluent_kafka import Consumer, KafkaError, Message, Producer, TopicPartition

from .config import Settings
from .detector import CredentialStuffingDetector
from .models import DetectionEvent
from .processor import DetectionProcessor

logger = logging.getLogger(__name__)


class PublicationError(RuntimeError):
    pass


class ProducerClient(Protocol):
    def produce(
        self,
        topic: str,
        value: bytes,
        key: str,
        on_delivery: Callable[[Any, Any], None],
    ) -> None: ...

    def flush(self, timeout: float | None = None) -> int: ...


class ConsumerClient(Protocol):
    def subscribe(self, topics: list[str]) -> None: ...

    def poll(self, timeout: float = 0.0) -> Message | None: ...

    def commit(self, *, message: Message, asynchronous: bool = True) -> Any: ...

    def seek(self, partition: TopicPartition) -> None: ...

    def assignment(self) -> list[TopicPartition]: ...

    def close(self) -> None: ...


class DetectionEventPublisher:
    def __init__(self, settings: Settings, producer: ProducerClient | None = None) -> None:
        self._settings = settings
        self._producer = producer or Producer(
            {
                "bootstrap.servers": settings.kafka_bootstrap_servers,
                "client.id": f"{settings.kafka_client_id}-detection-producer",
                "enable.idempotence": True,
                "acks": "all",
            }
        )

    @staticmethod
    def serialize(detection: DetectionEvent) -> bytes:
        return detection.model_dump_json(exclude_none=False).encode("utf-8")

    def publish(self, detection: DetectionEvent) -> None:
        delivery_errors: list[str] = []

        def delivered(error: object, _message: object) -> None:
            if error is not None:
                delivery_errors.append(type(error).__name__)

        self._producer.produce(
            self._settings.kafka_output_topic,
            value=self.serialize(detection),
            key=str(detection.event_id),
            on_delivery=delivered,
        )
        remaining = self._producer.flush(timeout=10.0)
        if remaining or delivery_errors:
            raise PublicationError("detection event publication failed")

    def close(self) -> None:
        self._producer.flush(timeout=5.0)


class DetectionConsumerWorker:
    def __init__(
        self,
        settings: Settings,
        processor: DetectionProcessor,
        publisher: DetectionEventPublisher,
        consumer: ConsumerClient,
    ) -> None:
        self._settings = settings
        self._processor = processor
        self._publisher = publisher
        self._consumer = consumer
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._state_lock = threading.Lock()
        self._started = False
        self._stopping = False
        self._last_poll_monotonic: float | None = None
        self._has_assignment = False
        self._fatal_exception_class: str | None = None

    @classmethod
    def build(cls, settings: Settings) -> "DetectionConsumerWorker":
        processor = DetectionProcessor(CredentialStuffingDetector(settings))
        publisher = DetectionEventPublisher(settings)
        consumer = cast(
            ConsumerClient,
            Consumer(
                {
                    "bootstrap.servers": settings.kafka_bootstrap_servers,
                    "client.id": f"{settings.kafka_client_id}-detection-consumer",
                    "group.id": settings.kafka_consumer_group,
                    "enable.auto.commit": False,
                    "enable.auto.offset.store": False,
                    "auto.offset.reset": "earliest",
                }
            ),
        )
        return cls(settings, processor, publisher, consumer)

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("detection consumer already started")
        logger.info("Detection Kafka consumer starting")
        try:
            self._consumer.subscribe([self._settings.kafka_input_topic])
        except Exception as exc:
            self._record_failure(type(exc).__name__)
            logger.error(
                "Detection Kafka consumer startup failed",
                extra={"error_class": type(exc).__name__},
            )
            raise
        self._thread = threading.Thread(
            target=self._run,
            name="credential-stuffing-detection-consumer",
            daemon=True,
        )
        try:
            self._thread.start()
        except Exception as exc:
            self._record_failure(type(exc).__name__)
            logger.error(
                "Detection Kafka consumer thread startup failed",
                extra={"error_class": type(exc).__name__},
            )
            raise

    def _run(self) -> None:
        with self._state_lock:
            self._started = True
            self._last_poll_monotonic = time.monotonic()
        logger.info("Detection Kafka consumer poll loop started")
        try:
            self._consume_loop()
        except BaseException as exc:  # noqa: BLE001
            if not self._is_stopping():
                self._record_failure(type(exc).__name__)
                logger.error(
                    "Detection Kafka consumer loop unexpectedly terminated",
                    extra={"error_class": type(exc).__name__},
                )
        finally:
            if not self._is_stopping() and self.fatal_exception_class is None:
                self._record_failure("UnexpectedConsumerTermination")
                logger.error(
                    "Detection Kafka consumer loop unexpectedly finished",
                    extra={"error_class": "UnexpectedConsumerTermination"},
                )

    def _consume_loop(self) -> None:
        while not self._stop_event.is_set():
            message = self._consumer.poll(self._settings.kafka_poll_timeout_seconds)
            assigned = bool(self._consumer.assignment())
            with self._state_lock:
                assignment_changed = assigned != self._has_assignment
                self._has_assignment = assigned
                self._last_poll_monotonic = time.monotonic()
            if assignment_changed:
                logger.info(
                    "Detection Kafka consumer assignment changed",
                    extra={"assignment_state": "ASSIGNED" if assigned else "UNASSIGNED"},
                )
            if message is None:
                continue
            error = message.error()
            if error is not None:
                if error.code() != KafkaError._PARTITION_EOF:
                    logger.warning(
                        "Kafka input error",
                        extra={"error_class": type(error).__name__},
                    )
                continue
            self._handle(message)

    def _record_failure(self, exception_class: str) -> None:
        with self._state_lock:
            self._fatal_exception_class = exception_class

    def _is_stopping(self) -> bool:
        with self._state_lock:
            return self._stopping

    @property
    def fatal_exception_class(self) -> str | None:
        with self._state_lock:
            return self._fatal_exception_class

    def health_status(self) -> str:
        thread = self._thread
        with self._state_lock:
            last_poll = self._last_poll_monotonic
            operational = (
                self._started
                and not self._stopping
                and self._fatal_exception_class is None
                and self._has_assignment
                and thread is not None
                and thread.is_alive()
                and last_poll is not None
                and time.monotonic() - last_poll
                <= self._settings.kafka_consumer_stale_after_seconds
            )
        return "UP" if operational else "DOWN"

    def _handle(self, message: Message) -> None:
        try:
            value = message.value()
            if value is None:
                raise TypeError("Kafka record value is absent")
            raw_snapshot = json.loads(value)
        except (json.JSONDecodeError, UnicodeDecodeError, TypeError):
            logger.info(
                "Kafka record skipped",
                extra={"skip_reason": "invalid_json", "offset": message.offset()},
            )
            self._consumer.commit(message=message, asynchronous=False)
            return

        try:
            outcome = self._processor.process(raw_snapshot)
            if outcome.detection is not None:
                self._publisher.publish(outcome.detection)
                logger.info(
                    "Credential stuffing detection published",
                    extra={
                        "feature_snapshot_id": str(outcome.detection.feature_snapshot_id),
                        "detection_event_id": str(outcome.detection.event_id),
                        "tenant_id": str(outcome.detection.tenant_id),
                        "detection_type": outcome.detection.detection_type,
                        "detection_variant": outcome.detection.detection_variant.value,
                        "matched_rules": [
                            rule.value for rule in outcome.detection.matched_rules
                        ],
                    },
                )
            self._consumer.commit(message=message, asynchronous=False)
        # Processing/publication failure must not commit; seek permits retry.
        except Exception as exc:  # noqa: BLE001
            feature_snapshot_id = (
                raw_snapshot.get("event_id") if isinstance(raw_snapshot, dict) else None
            )
            logger.error(
                "Credential stuffing detection processing failed",
                extra={
                    "feature_snapshot_id": feature_snapshot_id,
                    "error_class": type(exc).__name__,
                },
            )
            topic = message.topic()
            partition = message.partition()
            offset = message.offset()
            if topic is not None and partition is not None and offset is not None:
                self._consumer.seek(TopicPartition(topic, partition, offset))
            self._stop_event.wait(self._settings.kafka_retry_backoff_seconds)

    def stop(self) -> None:
        with self._state_lock:
            self._stopping = True
        self._stop_event.set()
        if self._thread is not None and self._thread.ident is not None:
            self._thread.join(timeout=self._settings.kafka_poll_timeout_seconds + 5.0)
        self._consumer.close()
        self._publisher.close()
        logger.info("Detection Kafka consumer stopped")
