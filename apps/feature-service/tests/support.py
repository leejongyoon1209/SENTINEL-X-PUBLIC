import hmac
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5

import yaml

from feature_service.config import Settings
from feature_service.models import AuthenticationEvent, FailureCategory
from feature_service.state import StateMetrics

TEST_TENANT_ID = UUID("40000000-0000-0000-0000-000000000001")
TEST_EVENT_NAMESPACE = UUID("5be3172a-7f1b-5c1c-a1bc-ddf06d30ac35")
TEST_CORRELATION_SECRET = b"task-3-test-only-correlation-secret"
SCENARIO_DIRECTORY = (
    Path(__file__).resolve().parents[3]
    / "attack-lab"
    / "credential-stuffing"
    / "scenarios"
)


def settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "KAFKA_BOOTSTRAP_SERVERS": "localhost:9092",
        "KAFKA_CLIENT_ID": "feature-service-test",
        "KAFKA_CONSUMER_GROUP": "feature-service-test-v1",
        "REDIS_HOST": "localhost",
        "REDIS_PORT": 6379,
        "REDIS_PASSWORD": "test-only",
        "REDIS_DATABASE": 0,
        "SENTINEL_FEATURE_CONSUMER_ENABLED": False,
        "SENTINEL_FEATURE_WINDOW_SECONDS": 300,
        "SENTINEL_FEATURE_ALLOWED_LATENESS_SECONDS": 60,
        "SENTINEL_FEATURE_FUTURE_SKEW_SECONDS": 30,
        "SENTINEL_FEATURE_STATE_TTL_SECONDS": 900,
    }
    values.update(overrides)
    return Settings.model_validate(values)


def correlation_key(identifier: str) -> str:
    return hmac.new(
        TEST_CORRELATION_SECRET,
        identifier.strip().lower().encode("utf-8"),
        sha256,
    ).hexdigest()


def authentication_event(
    *,
    sequence: int,
    occurred_at: datetime,
    result: str = "FAILURE",
    failure_category: str | None = "BAD_CREDENTIALS",
    source_ip: str = "192.0.2.10",
    account_index: int = 1,
    event_type: str | None = None,
) -> dict[str, Any]:
    event_id = uuid5(TEST_EVENT_NAMESPACE, f"event-{sequence}")
    account = f"synthetic-user-{account_index}@example.test"
    terminal_type = event_type or f"AUTHENTICATION_{result}"
    payload: dict[str, object] = {
        "account_correlation_key_version": "v1",
        "account_correlation_key": correlation_key(account),
        "source_ip": source_ip,
        "authentication_result": result,
        "failure_category": failure_category,
        "http_method": "POST",
        "http_route": "/api/v1/auth/login",
    }
    if result == "SUCCESS":
        payload["role"] = "EMPLOYEE"
    return {
        "event_id": str(event_id),
        "event_type": terminal_type,
        "schema_name": "nexus.authentication.application-event",
        "schema_version": 2,
        "occurred_at": occurred_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        "ingested_at": occurred_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        "request_id": f"request-{sequence}",
        "trace_id": None,
        "session_id": (
            "30000000-0000-0000-0000-000000000001" if result == "SUCCESS" else None
        ),
        "user_id": (
            "50000000-0000-0000-0000-000000000001" if result == "SUCCESS" else None
        ),
        "tenant_id": str(TEST_TENANT_ID),
        "entity_id": None,
        "campaign_id": None,
        "source_service": "nexus-hr",
        "environment": "test",
        "payload": payload,
    }


class ReferenceStateStore:
    """Test-only event-time reference model; production canonical state is Redis."""

    def __init__(self, window_seconds: int = 300) -> None:
        self.window_seconds = window_seconds
        self.events: dict[UUID, AuthenticationEvent] = {}
        self.closed = False

    @staticmethod
    def _credential_failure(event: AuthenticationEvent) -> bool:
        return (
            event.event_type == "AUTHENTICATION_FAILURE"
            and event.payload.failure_category == FailureCategory.BAD_CREDENTIALS
        )

    def aggregate(self, event: AuthenticationEvent, _processing_epoch: float) -> StateMetrics:
        self.events.setdefault(event.event_id, event)
        minimum = event.occurred_at - timedelta(seconds=self.window_seconds)
        active = [
            candidate
            for candidate in self.events.values()
            if minimum < candidate.occurred_at <= event.occurred_at
        ]
        source = [
            candidate
            for candidate in active
            if candidate.tenant_id == event.tenant_id
            and candidate.payload.source_ip == event.payload.source_ip
        ]
        tenant = [candidate for candidate in active if candidate.tenant_id == event.tenant_id]
        source_failures = [candidate for candidate in source if self._credential_failure(candidate)]
        tenant_failures = [candidate for candidate in tenant if self._credential_failure(candidate)]
        account_failures = [
            candidate
            for candidate in tenant_failures
            if candidate.payload.account_correlation_key
            == event.payload.account_correlation_key
        ]
        recent = len(account_failures) if event.event_type == "AUTHENTICATION_SUCCESS" else 0
        return StateMetrics(
            source_attempts=len(source),
            source_failures=len(source_failures),
            source_successes=sum(
                candidate.event_type == "AUTHENTICATION_SUCCESS" for candidate in source
            ),
            source_unique_accounts=len(
                {candidate.payload.account_correlation_key for candidate in source}
            ),
            source_unique_failed_accounts=len(
                {candidate.payload.account_correlation_key for candidate in source_failures}
            ),
            tenant_attempts=len(tenant),
            tenant_failures=len(tenant_failures),
            tenant_successes=sum(
                candidate.event_type == "AUTHENTICATION_SUCCESS" for candidate in tenant
            ),
            tenant_unique_failed_accounts=len(
                {candidate.payload.account_correlation_key for candidate in tenant_failures}
            ),
            tenant_unique_failure_sources=len(
                {str(candidate.payload.source_ip) for candidate in tenant_failures}
            ),
            recent_account_failures=recent,
        )

    def close(self) -> None:
        self.closed = True


def load_scenario(filename: str) -> dict[str, Any]:
    return yaml.safe_load((SCENARIO_DIRECTORY / filename).read_text(encoding="utf-8"))


def replay_scenario(
    scenario: dict[str, Any], processor: Any, start: datetime
) -> list[Any]:
    attempts = scenario["attempts"]
    outcomes = attempts.get("outcome_sequence") or (
        ["FAILURE"] * attempts["failures"] + ["SUCCESS"] * attempts["successes"]
    )
    snapshots = []
    for index, outcome in enumerate(outcomes):
        account_index = (index % scenario["accounts"]["count"]) + 1
        if outcome == "SUCCESS" and scenario["attempts"].get("success_account_index"):
            account_index = scenario["attempts"]["success_account_index"]
        occurred_at = start + timedelta(
            milliseconds=(
                attempts["schedule"]["start_offset_ms"]
                + index * attempts["schedule"]["interval_ms"]
            )
        )
        raw = authentication_event(
            sequence=scenario["seed"] * 100 + index,
            occurred_at=occurred_at,
            result=outcome,
            failure_category="BAD_CREDENTIALS" if outcome == "FAILURE" else None,
            source_ip=scenario["sources"]["addresses"][
                index % scenario["sources"]["count"]
            ],
            account_index=account_index,
        )
        outcome_record = processor.process(raw, processing_time=occurred_at)
        snapshots.append(outcome_record.snapshot)
    return snapshots
