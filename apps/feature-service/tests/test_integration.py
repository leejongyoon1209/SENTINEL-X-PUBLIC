import json
import time
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import uuid4

import pytest
from confluent_kafka import Consumer, Producer
from confluent_kafka.admin import AdminClient, NewTopic
from redis import Redis
from testcontainers.kafka import KafkaContainer
from testcontainers.redis import RedisContainer

from feature_service.kafka import (
    ConsumerClient,
    FeatureConsumerWorker,
    FeatureSnapshotPublisher,
)
from feature_service.models import FeatureSnapshot
from feature_service.processor import AuthenticationFeatureProcessor
from feature_service.state import RedisAuthenticationStateStore

from .support import authentication_event, settings

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def redis_container() -> Any:
    with RedisContainer("redis:8", password="task-3-test-only-redis") as container:
        yield container


@pytest.fixture(scope="module")
def kafka_container() -> Any:
    container = KafkaContainer().with_kraft()
    container.start(timeout=90)
    try:
        yield container
    finally:
        container.stop()


def redis_client(container: Any) -> Redis:
    return cast(Redis, container.get_client(decode_responses=True))


def test_real_redis_lua_is_idempotent_bounded_and_restart_safe(redis_container: Any) -> None:
    client = redis_client(redis_container)
    client.flushdb()
    configured = settings(
        REDIS_HOST=redis_container.get_container_host_ip(),
        REDIS_PORT=int(redis_container.get_exposed_port(6379)),
        REDIS_PASSWORD="task-3-test-only-redis",
    )
    now = datetime.now(UTC)
    first_store = RedisAuthenticationStateStore(configured, client)
    first_processor = AuthenticationFeatureProcessor(configured, first_store)
    failure = authentication_event(sequence=100, occurred_at=now)
    first = first_processor.process(failure, now)
    duplicate = first_processor.process(failure, now + timedelta(seconds=1))
    assert first.snapshot is not None
    assert duplicate.snapshot is not None
    assert duplicate.snapshot.source_features.auth_attempt_count_5m == 1
    assert duplicate.snapshot.event_id == first.snapshot.event_id
    keys = cast(list[str], client.scan_iter("sentinel:feature:auth:v1:*"))
    assert keys
    assert all(0 < client.ttl(key) <= 900 for key in keys)
    first_processor.close()

    restarted_client = redis_client(redis_container)
    restarted_store = RedisAuthenticationStateStore(configured, restarted_client)
    restarted = AuthenticationFeatureProcessor(configured, restarted_store)
    success = authentication_event(
        sequence=101,
        occurred_at=now + timedelta(seconds=2),
        result="SUCCESS",
        failure_category=None,
    )
    after_restart = restarted.process(success, now + timedelta(seconds=2))
    assert after_restart.snapshot is not None
    assert after_restart.snapshot.source_features.auth_attempt_count_5m == 2
    assert after_restart.snapshot.account_transition_features.recent_failure_count_before_success == 1
    restarted.close()


def test_real_redis_distinct_identity_cardinality(redis_container: Any) -> None:
    client = redis_client(redis_container)
    configured = settings(
        REDIS_HOST=redis_container.get_container_host_ip(),
        REDIS_PORT=int(redis_container.get_exposed_port(6379)),
        REDIS_PASSWORD="task-3-test-only-redis",
    )
    processor = AuthenticationFeatureProcessor(
        configured, RedisAuthenticationStateStore(configured, client)
    )
    reference = datetime(2026, 8, 9, 12, 0, tzinfo=UTC)
    try:
        client.flushdb()
        repeated_account = [
            authentication_event(
                sequence=300 + offset,
                occurred_at=reference + timedelta(seconds=offset),
                account_index=1,
                source_ip="192.0.2.10",
            )
            for offset in range(3)
        ]
        result = None
        for offset, event in enumerate(repeated_account):
            result = processor.process(event, reference + timedelta(seconds=offset))
        assert result is not None and result.snapshot is not None
        snapshot = result.snapshot
        assert snapshot.source_features.auth_attempt_count_5m == 3
        assert snapshot.source_features.failed_login_count_5m == 3
        assert snapshot.source_features.unique_accounts_attempted_5m == 1
        assert snapshot.source_features.unique_accounts_failed_5m == 1
        assert snapshot.tenant_features.tenant_unique_failed_accounts_5m == 1

        replay = processor.process(repeated_account[-1], reference + timedelta(seconds=3))
        assert replay.snapshot is not None
        assert replay.snapshot.source_features.auth_attempt_count_5m == 3
        assert replay.snapshot.source_features.unique_accounts_attempted_5m == 1

        client.flushdb()
        for offset, account_index in enumerate([1, 1, 2, 2, 3]):
            result = processor.process(
                authentication_event(
                    sequence=310 + offset,
                    occurred_at=reference + timedelta(seconds=offset),
                    account_index=account_index,
                    source_ip="192.0.2.10",
                ),
                reference + timedelta(seconds=offset),
            )
        assert result is not None and result.snapshot is not None
        snapshot = result.snapshot
        assert snapshot.source_features.auth_attempt_count_5m == 5
        assert snapshot.source_features.failed_login_count_5m == 5
        assert snapshot.source_features.unique_accounts_attempted_5m == 3
        assert snapshot.source_features.unique_accounts_failed_5m == 3
        assert snapshot.tenant_features.tenant_unique_failed_accounts_5m == 3

        client.flushdb()
        for offset, account_index in enumerate([1, 2, 3]):
            result = processor.process(
                authentication_event(
                    sequence=320 + offset,
                    occurred_at=reference + timedelta(seconds=offset),
                    account_index=account_index,
                    source_ip="192.0.2.10",
                ),
                reference + timedelta(seconds=offset),
            )
        assert result is not None and result.snapshot is not None
        assert result.snapshot.tenant_features.tenant_unique_failure_sources_5m == 1

        second_source = processor.process(
            authentication_event(
                sequence=323,
                occurred_at=reference + timedelta(seconds=3),
                account_index=4,
                source_ip="192.0.2.11",
            ),
            reference + timedelta(seconds=3),
        )
        assert second_source.snapshot is not None
        assert second_source.snapshot.tenant_features.tenant_unique_failure_sources_5m == 2
        assert second_source.snapshot.tenant_features.tenant_unique_failed_accounts_5m == 4
    finally:
        processor.close()


def test_real_redis_late_event_window_preserves_newer_state(redis_container: Any) -> None:
    client = redis_client(redis_container)
    client.flushdb()
    configured = settings(
        REDIS_HOST=redis_container.get_container_host_ip(),
        REDIS_PORT=int(redis_container.get_exposed_port(6379)),
        REDIS_PASSWORD="task-3-test-only-redis",
    )
    processor = AuthenticationFeatureProcessor(
        configured, RedisAuthenticationStateStore(configured, client)
    )
    reference = datetime(2026, 8, 9, 12, 10, tzinfo=UTC)
    e1_time = reference - timedelta(minutes=5, seconds=30)
    e2_time = reference - timedelta(minutes=4, seconds=30)
    e1 = authentication_event(sequence=400, occurred_at=e1_time)
    e2 = authentication_event(sequence=401, occurred_at=e2_time)
    e3 = authentication_event(
        sequence=402,
        occurred_at=reference,
        result="SUCCESS",
        failure_category=None,
    )
    late = authentication_event(sequence=403, occurred_at=reference - timedelta(minutes=1))
    try:
        processor.process(e1, e1_time)
        processor.process(e2, e2_time)
        processor.process(e3, reference)
        result = processor.process(late, reference)

        assert result.snapshot is not None
        snapshot = result.snapshot
        assert snapshot.source_features.auth_attempt_count_5m == 3
        assert snapshot.source_features.failed_login_count_5m == 3
        assert snapshot.source_features.successful_login_count_5m == 0

        attempt_keys = list(
            client.scan_iter("sentinel:feature:auth:v1:source:*:attempts")
        )
        assert len(attempt_keys) == 1
        assert client.zscore(attempt_keys[0], str(e1["event_id"])) is not None
        assert client.zscore(attempt_keys[0], str(e2["event_id"])) is not None
        assert client.zscore(attempt_keys[0], str(e3["event_id"])) is not None
    finally:
        processor.close()


def test_real_redis_cleanup_and_open_window_boundaries(redis_container: Any) -> None:
    client = redis_client(redis_container)
    client.flushdb()
    configured = settings(
        REDIS_HOST=redis_container.get_container_host_ip(),
        REDIS_PORT=int(redis_container.get_exposed_port(6379)),
        REDIS_PASSWORD="task-3-test-only-redis",
    )
    processor = AuthenticationFeatureProcessor(
        configured, RedisAuthenticationStateStore(configured, client)
    )
    reference = datetime(2026, 8, 9, 12, 10, tzinfo=UTC)
    before_time = reference - timedelta(minutes=6, milliseconds=1)
    exact_time = reference - timedelta(minutes=6)
    after_time = exact_time + timedelta(milliseconds=1)
    before = authentication_event(sequence=410, occurred_at=before_time)
    exact = authentication_event(sequence=411, occurred_at=exact_time)
    after = authentication_event(sequence=412, occurred_at=after_time)
    current = authentication_event(
        sequence=413,
        occurred_at=reference,
        result="SUCCESS",
        failure_category=None,
    )
    late = authentication_event(sequence=414, occurred_at=reference - timedelta(minutes=1))
    try:
        processor.process(before, before_time)
        processor.process(exact, exact_time)
        processor.process(after, after_time)
        processor.process(current, reference)
        result = processor.process(late, reference)

        assert result.snapshot is not None
        snapshot = result.snapshot
        assert snapshot.source_features.auth_attempt_count_5m == 2
        assert snapshot.source_features.failed_login_count_5m == 2
        assert snapshot.source_features.successful_login_count_5m == 0

        attempt_keys = list(
            client.scan_iter("sentinel:feature:auth:v1:source:*:attempts")
        )
        assert len(attempt_keys) == 1
        attempts_key = attempt_keys[0]
        assert client.zscore(attempts_key, str(before["event_id"])) is None
        assert client.zscore(attempts_key, str(exact["event_id"])) is not None
        assert client.zscore(attempts_key, str(after["event_id"])) is not None
        assert 0 < client.ttl(attempts_key) <= configured.feature_state_ttl_seconds
    finally:
        processor.close()


def test_kafka_redis_kafka_vertical_path(
    kafka_container: Any, redis_container: Any
) -> None:
    redis_client(redis_container).flushdb()
    bootstrap = kafka_container.get_bootstrap_server()
    input_topic = f"task3-input-{uuid4()}"
    output_topic = f"task3-output-{uuid4()}"
    admin = AdminClient({"bootstrap.servers": bootstrap})
    futures = admin.create_topics(
        [NewTopic(input_topic, 1, 1), NewTopic(output_topic, 1, 1)]
    )
    for future in futures.values():
        future.result(timeout=30)

    configured = settings(
        KAFKA_BOOTSTRAP_SERVERS=bootstrap,
        KAFKA_CONSUMER_GROUP=f"task3-worker-{uuid4()}",
        SENTINEL_FEATURE_INPUT_TOPIC=input_topic,
        SENTINEL_FEATURE_OUTPUT_TOPIC=output_topic,
        REDIS_HOST=redis_container.get_container_host_ip(),
        REDIS_PORT=int(redis_container.get_exposed_port(6379)),
        REDIS_PASSWORD="task-3-test-only-redis",
    )
    state = RedisAuthenticationStateStore(configured, redis_client(redis_container))
    processor = AuthenticationFeatureProcessor(configured, state)
    publisher = FeatureSnapshotPublisher(configured)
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
    worker = FeatureConsumerWorker(configured, processor, publisher, input_consumer)
    output_consumer = Consumer(
        {
            "bootstrap.servers": bootstrap,
            "group.id": f"task3-output-reader-{uuid4()}",
            "auto.offset.reset": "earliest",
        }
    )
    output_consumer.subscribe([output_topic])
    worker.start()
    try:
        raw = authentication_event(sequence=200, occurred_at=datetime.now(UTC))
        producer = Producer({"bootstrap.servers": bootstrap})
        producer.produce(input_topic, json.dumps(raw).encode())
        assert producer.flush(10) == 0

        deadline = time.monotonic() + 30
        record = None
        while time.monotonic() < deadline:
            candidate = output_consumer.poll(1.0)
            if candidate is not None and candidate.error() is None:
                record = candidate
                break
        assert record is not None
        snapshot = FeatureSnapshot.model_validate_json(record.value())
        assert snapshot.schema_version == 1
        assert snapshot.window_seconds == 300
        assert snapshot.source_features.auth_attempt_count_5m == 1
        assert snapshot.tenant_features.tenant_auth_attempt_count_5m == 1
        assert snapshot.account_transition_features.success_after_failure is False
    finally:
        worker.stop()
        output_consumer.close()
