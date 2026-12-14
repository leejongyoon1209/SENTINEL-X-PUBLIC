import json
import time
from typing import Any, cast
from uuid import UUID, uuid4

import pytest
from confluent_kafka import Consumer, Producer
from confluent_kafka.admin import AdminClient, NewTopic
from testcontainers.kafka import KafkaContainer

from detection_service.detector import CredentialStuffingDetector
from detection_service.kafka import (
    ConsumerClient,
    DetectionConsumerWorker,
    DetectionEventPublisher,
)
from detection_service.models import DetectionEvent, DetectionVariant
from detection_service.processor import DetectionProcessor

from .support import feature_snapshot, matching_source, settings

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def kafka_container() -> Any:
    container = KafkaContainer().with_kraft()
    container.start(timeout=90)
    try:
        yield container
    finally:
        container.stop()


def test_kafka_feature_to_detection_vertical_path(kafka_container: Any) -> None:
    bootstrap = kafka_container.get_bootstrap_server()
    input_topic = f"task4-input-{uuid4()}"
    output_topic = f"task4-output-{uuid4()}"
    admin = AdminClient({"bootstrap.servers": bootstrap})
    futures = admin.create_topics(
        [NewTopic(input_topic, 1, 1), NewTopic(output_topic, 1, 1)]
    )
    for future in futures.values():
        future.result(timeout=30)

    configured = settings(
        KAFKA_BOOTSTRAP_SERVERS=bootstrap,
        KAFKA_CONSUMER_GROUP=f"task4-worker-{uuid4()}",
        SENTINEL_DETECTION_INPUT_TOPIC=input_topic,
        SENTINEL_DETECTION_OUTPUT_TOPIC=output_topic,
    )
    input_consumer = cast(
        ConsumerClient,
        Consumer(
            {
                "bootstrap.servers": bootstrap,
                "group.id": configured.kafka_consumer_group,
                "auto.offset.reset": "earliest",
                "enable.auto.commit": False,
                "enable.auto.offset.store": False,
            }
        ),
    )
    worker = DetectionConsumerWorker(
        configured,
        DetectionProcessor(CredentialStuffingDetector(configured)),
        DetectionEventPublisher(configured),
        input_consumer,
    )
    output_consumer = Consumer(
        {
            "bootstrap.servers": bootstrap,
            "group.id": f"task4-output-reader-{uuid4()}",
            "auto.offset.reset": "earliest",
        }
    )
    output_consumer.subscribe([output_topic])
    worker.start()
    try:
        producer = Producer({"bootstrap.servers": bootstrap})
        producer.produce(input_topic, json.dumps(feature_snapshot(sequence=1)).encode())
        positive = feature_snapshot(sequence=2, source=matching_source())
        producer.produce(input_topic, json.dumps(positive).encode())
        assert producer.flush(10) == 0

        deadline = time.monotonic() + 30
        records = []
        while time.monotonic() < deadline:
            candidate = output_consumer.poll(1.0)
            if candidate is not None and candidate.error() is None:
                records.append(candidate)
                break
        assert len(records) == 1
        detection = DetectionEvent.model_validate_json(records[0].value())
        assert detection.feature_snapshot_id == UUID(str(positive["event_id"]))
        assert detection.detection_variant == DetectionVariant.CONCENTRATED
        assert detection.schema_version == 2
        assert str(detection.source_ip) == "192.0.2.10"

        assert output_consumer.poll(2.0) is None
    finally:
        worker.stop()
        output_consumer.close()
