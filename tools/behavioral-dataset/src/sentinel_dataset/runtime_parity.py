import argparse
import json
import os
import time
from dataclasses import dataclass
from http.client import HTTPResponse
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

from confluent_kafka import Consumer, Producer, TopicPartition
from feature_service.models import FeatureSnapshot
from redis import Redis

from .parity import ParityResult, compare

INPUT_TOPIC = "sentinel.app.security"
OUTPUT_TOPIC = "sentinel.features.entity"
FEATURE_KEY_PATTERN = "sentinel:feature:auth:v1:*"


@dataclass(frozen=True)
class Scenario:
    name: str
    attempts: tuple[tuple[str, str], ...]


def _scenarios(password: str) -> tuple[Scenario, ...]:
    return (
        Scenario("ordinary-login", (("demo@acme.example", password),)),
        Scenario(
            "password-mistake-success",
            (("demo@acme.example", "wrong-password"), ("demo@acme.example", password)),
        ),
        Scenario(
            "shared-nat",
            tuple((f"unknown-{index}@acme.example", "wrong-password") for index in range(3)),
        ),
        Scenario(
            "short-benign-burst",
            tuple(("demo@acme.example", password) for _ in range(3)),
        ),
    )


def _consumer(bootstrap: str) -> Consumer:
    consumer = Consumer(
        {
            "bootstrap.servers": bootstrap,
            "group.id": f"task8-parity-{uuid4()}",
            "auto.offset.reset": "latest",
            "enable.auto.commit": False,
        }
    )
    metadata = consumer.list_topics(timeout=10)
    positions: list[TopicPartition] = []
    for topic_name in (INPUT_TOPIC, OUTPUT_TOPIC):
        topic = metadata.topics.get(topic_name)
        if topic is None or topic.error is not None:
            consumer.close()
            raise RuntimeError(f"Kafka parity topic unavailable: {topic_name}")
        for partition_id in topic.partitions:
            partition = TopicPartition(topic_name, partition_id)
            _, high = consumer.get_watermark_offsets(partition, timeout=10, cached=False)
            positions.append(TopicPartition(topic_name, partition_id, high))
    consumer.assign(positions)
    return consumer


def _post_login(base_url: str, email: str, password: str, request_id: str) -> tuple[int, str]:
    request = Request(
        f"{base_url.rstrip('/')}/api/nexus/api/v1/auth/login",
        data=json.dumps({"tenant": "acme", "email": email, "password": password}).encode(),
        headers={"Content-Type": "application/json", "X-Request-ID": request_id},
        method="POST",
    )
    try:
        response: HTTPResponse = urlopen(request, timeout=10)
        response.read()
        return response.status, response.headers.get("X-Request-ID", request_id)
    except HTTPError as error:
        error.read()
        return error.code, error.headers.get("X-Request-ID", request_id)


def _collect(
    consumer: Consumer,
    request_ids: set[str],
    source_event_ids: set[str] | None,
    expected: int,
    timeout_seconds: float = 20,
) -> tuple[list[dict[str, object]], list[FeatureSnapshot]]:
    events: dict[str, dict[str, object]] = {}
    snapshots: dict[str, FeatureSnapshot] = {}
    deadline = time.monotonic() + timeout_seconds

    def incomplete() -> bool:
        if source_event_ids is None:
            return len(events) < expected or len(snapshots) < expected
        return len(snapshots) < expected

    while time.monotonic() < deadline and incomplete():
        message = consumer.poll(0.5)
        if message is None or message.error():
            continue
        raw_value = message.value()
        if raw_value is None:
            continue
        value = json.loads(raw_value.decode("utf-8"))
        if (
            message.topic() == INPUT_TOPIC
            and value.get("request_id") in request_ids
            and value.get("event_type")
            in {"AUTHENTICATION_SUCCESS", "AUTHENTICATION_FAILURE"}
        ):
            events[str(value["event_id"])] = value
        elif message.topic() == OUTPUT_TOPIC:
            source_id = str(value.get("source_event_id"))
            accepted_ids = source_event_ids or set(events)
            if source_id in accepted_ids:
                snapshots[source_id] = FeatureSnapshot.model_validate(value)
    ordered_events = sorted(events.values(), key=lambda row: str(row["occurred_at"]))
    if ordered_events:
        ordered_snapshots = [
            snapshots[str(row["event_id"])]
            for row in ordered_events
            if str(row["event_id"]) in snapshots
        ]
    else:
        ordered_snapshots = sorted(
            snapshots.values(),
            key=lambda snapshot: (snapshot.occurred_at, str(snapshot.source_event_id)),
        )
    return ordered_events, ordered_snapshots


def _clear_feature_state(redis_client: Redis) -> None:
    keys = list(redis_client.scan_iter(FEATURE_KEY_PATTERN))
    if keys:
        redis_client.delete(*keys)


def run(
    bootstrap: str,
    redis_host: str,
    redis_password: str,
    base_url: str,
    password: str,
) -> dict[str, object]:
    redis_client = Redis(host=redis_host, password=redis_password, decode_responses=True)
    producer = Producer({"bootstrap.servers": bootstrap, "client.id": "task8-parity"})
    results: dict[str, object] = {}
    try:
        for scenario in _scenarios(password):
            _clear_feature_state(redis_client)
            http_consumer = _consumer(bootstrap)
            request_id_list = [f"task8-{scenario.name}-{uuid4()}" for _ in scenario.attempts]
            responses = [
                _post_login(base_url, email, attempt_password, request_id)
                for (email, attempt_password), request_id in zip(
                    scenario.attempts, request_id_list, strict=True
                )
            ]
            statuses = [response[0] for response in responses]
            request_ids = {response[1] for response in responses}
            events, http_snapshots = _collect(
                http_consumer, request_ids, None, len(scenario.attempts)
            )
            if len(events) != len(scenario.attempts):
                raise RuntimeError(
                    f"{scenario.name}: HTTP application events incomplete "
                    f"(statuses={statuses}, request_ids={sorted(request_ids)})"
                )
            event_ids = {str(event["event_id"]) for event in events}
            http_consumer.close()
            if len(http_snapshots) != len(events):
                raise RuntimeError(f"{scenario.name}: HTTP feature snapshots incomplete")

            _clear_feature_state(redis_client)
            replay_consumer = _consumer(bootstrap)
            for event in events:
                producer.produce(INPUT_TOPIC, json.dumps(event).encode("utf-8"))
            producer.flush(10)
            _, replay_snapshots = _collect(replay_consumer, set(), event_ids, len(events))
            replay_consumer.close()
            if len(replay_snapshots) != len(events):
                raise RuntimeError(f"{scenario.name}: replay feature snapshots incomplete")
            comparisons: list[ParityResult] = [
                compare(http_snapshot, replay_snapshot)
                for http_snapshot, replay_snapshot in zip(
                    http_snapshots, replay_snapshots, strict=True
                )
            ]
            results[scenario.name] = {
                "http_statuses": statuses,
                "events": len(events),
                "counts": all(item.counts for item in comparisons),
                "distinct_counts": all(item.distinct_counts for item in comparisons),
                "rates": all(item.rates for item in comparisons),
                "transitions": all(item.transitions for item in comparisons),
                "window": all(item.window for item in comparisons),
                "passed": all(item.passed for item in comparisons),
            }
    finally:
        _clear_feature_state(redis_client)
        redis_client.close()
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Task 8 real-HTTP feature parity")
    parser.add_argument("--bootstrap", default="kafka:9092")
    parser.add_argument("--redis-host", default="redis")
    parser.add_argument("--redis-password", default=os.getenv("REDIS_PASSWORD"))
    parser.add_argument("--base-url", default="http://nginx:8080")
    parser.add_argument("--demo-password", default=os.getenv("NEXUS_DEV_PASSWORD"))
    arguments = parser.parse_args()
    if not arguments.redis_password or not arguments.demo_password:
        parser.error("REDIS_PASSWORD and NEXUS_DEV_PASSWORD are required")
    results = run(
        arguments.bootstrap,
        arguments.redis_host,
        arguments.redis_password,
        arguments.base_url,
        arguments.demo_password,
    )
    print(json.dumps(results, sort_keys=True))
    if not all(
        isinstance(result, dict) and bool(result.get("passed")) for result in results.values()
    ):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
