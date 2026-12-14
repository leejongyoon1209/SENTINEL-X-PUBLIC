from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5

import yaml

from detection_service.config import Settings

TEST_TENANT_ID = UUID("40000000-0000-0000-0000-000000000001")
TEST_EVENT_NAMESPACE = UUID("8a01f2f7-3402-5bf8-a34f-ee44d755c150")
SCENARIO_DIRECTORY = (
    Path(__file__).resolve().parents[3]
    / "attack-lab"
    / "credential-stuffing"
    / "scenarios"
)
NOW = datetime(2026, 8, 9, 6, 0, tzinfo=UTC)


def settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "KAFKA_BOOTSTRAP_SERVERS": "localhost:9092",
        "KAFKA_CLIENT_ID": "detection-service-test",
        "KAFKA_CONSUMER_GROUP": "sentinel-detection-service-test-v1",
        "SENTINEL_DETECTION_CONSUMER_ENABLED": False,
    }
    values.update(overrides)
    return Settings.model_validate(values)


def feature_snapshot(
    *,
    sequence: int = 1,
    result: str = "FAILURE",
    source: dict[str, int | float] | None = None,
    tenant: dict[str, int | float] | None = None,
    transition: dict[str, int | bool] | None = None,
    occurred_at: datetime = NOW,
) -> dict[str, Any]:
    source_values: dict[str, int | float] = {
        "auth_attempt_count_5m": 1,
        "failed_login_count_5m": 1 if result == "FAILURE" else 0,
        "successful_login_count_5m": 1 if result == "SUCCESS" else 0,
        "unique_accounts_attempted_5m": 1,
        "unique_accounts_failed_5m": 1 if result == "FAILURE" else 0,
        "failure_rate_5m": 1.0 if result == "FAILURE" else 0.0,
        "attempt_velocity_5m": 0.2,
    }
    tenant_values: dict[str, int | float] = {
        "tenant_auth_attempt_count_5m": 1,
        "tenant_failed_login_count_5m": 1 if result == "FAILURE" else 0,
        "tenant_successful_login_count_5m": 1 if result == "SUCCESS" else 0,
        "tenant_unique_failed_accounts_5m": 1 if result == "FAILURE" else 0,
        "tenant_unique_failure_sources_5m": 1 if result == "FAILURE" else 0,
        "tenant_failure_rate_5m": 1.0 if result == "FAILURE" else 0.0,
    }
    transition_values: dict[str, int | bool] = {
        "recent_failure_count_before_success": 0,
        "success_after_failure": False,
    }
    source_values.update(source or {})
    tenant_values.update(tenant or {})
    transition_values.update(transition or {})
    event_id = uuid5(TEST_EVENT_NAMESPACE, f"snapshot-{sequence}")
    source_event_id = uuid5(TEST_EVENT_NAMESPACE, f"source-event-{sequence}")
    return {
        "event_id": str(event_id),
        "event_type": "AUTHENTICATION_BEHAVIOR_FEATURE_SNAPSHOT",
        "schema_name": "sentinel.authentication-behavior.feature-snapshot",
        "schema_version": 1,
        "occurred_at": occurred_at.isoformat().replace("+00:00", "Z"),
        "computed_at": occurred_at.isoformat().replace("+00:00", "Z"),
        "source_event_id": str(source_event_id),
        "request_id": f"request-{sequence}",
        "trace_id": None,
        "tenant_id": str(TEST_TENANT_ID),
        "source_ip": "192.0.2.10",
        "account_correlation_key_version": "v1",
        "account_correlation_key": sha256(f"account-{sequence}".encode()).hexdigest(),
        "authentication_result": result,
        "failure_category": "BAD_CREDENTIALS" if result == "FAILURE" else None,
        "window_seconds": 300,
        "source_service": "feature-service",
        "environment": "test",
        "source_features": source_values,
        "tenant_features": tenant_values,
        "account_transition_features": transition_values,
    }


def matching_source() -> dict[str, int | float]:
    return {
        "auth_attempt_count_5m": 12,
        "failed_login_count_5m": 10,
        "successful_login_count_5m": 2,
        "unique_accounts_attempted_5m": 10,
        "unique_accounts_failed_5m": 8,
        "failure_rate_5m": 0.80,
        "attempt_velocity_5m": 2.0,
    }


def matching_tenant() -> dict[str, int | float]:
    return {
        "tenant_auth_attempt_count_5m": 30,
        "tenant_failed_login_count_5m": 23,
        "tenant_successful_login_count_5m": 7,
        "tenant_unique_failed_accounts_5m": 15,
        "tenant_unique_failure_sources_5m": 5,
        "tenant_failure_rate_5m": 0.75,
    }


def load_scenario(filename: str) -> dict[str, Any]:
    return yaml.safe_load((SCENARIO_DIRECTORY / filename).read_text(encoding="utf-8"))


def scenario_snapshots(scenario: dict[str, Any]) -> list[dict[str, Any]]:
    attempts = scenario["attempts"]
    outcomes = attempts.get("outcome_sequence") or (
        ["FAILURE"] * attempts["failures"] + ["SUCCESS"] * attempts["successes"]
    )
    history: list[dict[str, Any]] = []
    snapshots: list[dict[str, Any]] = []
    start = NOW
    for index, result in enumerate(outcomes):
        account_index = (index % scenario["accounts"]["count"]) + 1
        if result == "SUCCESS" and attempts.get("success_account_index"):
            account_index = attempts["success_account_index"]
        occurred_at = start + timedelta(
            milliseconds=(
                attempts["schedule"]["start_offset_ms"]
                + index * attempts["schedule"]["interval_ms"]
            )
        )
        current = {
            "result": result,
            "account": account_index,
            "source": scenario["sources"]["addresses"][
                index % scenario["sources"]["count"]
            ],
            "occurred_at": occurred_at,
        }
        history.append(current)
        lower = occurred_at - timedelta(seconds=300)
        active = [item for item in history if lower < item["occurred_at"] <= occurred_at]
        source_events = [item for item in active if item["source"] == current["source"]]
        source_failures = [item for item in source_events if item["result"] == "FAILURE"]
        tenant_failures = [item for item in active if item["result"] == "FAILURE"]
        prior_account_failures = [
            item
            for item in tenant_failures
            if item["account"] == account_index and item is not current
        ]
        source = {
            "auth_attempt_count_5m": len(source_events),
            "failed_login_count_5m": len(source_failures),
            "successful_login_count_5m": len(source_events) - len(source_failures),
            "unique_accounts_attempted_5m": len(
                {item["account"] for item in source_events}
            ),
            "unique_accounts_failed_5m": len(
                {item["account"] for item in source_failures}
            ),
            "failure_rate_5m": len(source_failures) / len(source_events),
            "attempt_velocity_5m": len(source_events) / 5.0,
        }
        tenant = {
            "tenant_auth_attempt_count_5m": len(active),
            "tenant_failed_login_count_5m": len(tenant_failures),
            "tenant_successful_login_count_5m": len(active) - len(tenant_failures),
            "tenant_unique_failed_accounts_5m": len(
                {item["account"] for item in tenant_failures}
            ),
            "tenant_unique_failure_sources_5m": len(
                {item["source"] for item in tenant_failures}
            ),
            "tenant_failure_rate_5m": len(tenant_failures) / len(active),
        }
        transition = {
            "recent_failure_count_before_success": (
                len(prior_account_failures) if result == "SUCCESS" else 0
            ),
            "success_after_failure": result == "SUCCESS" and bool(prior_account_failures),
        }
        snapshot = feature_snapshot(
            sequence=scenario["seed"] * 100 + index,
            result=result,
            source=source,
            tenant=tenant,
            transition=transition,
            occurred_at=occurred_at,
        )
        snapshot["source_ip"] = current["source"]
        snapshot["account_correlation_key"] = sha256(
            f"synthetic-user-{account_index}@example.test".encode()
        ).hexdigest()
        snapshots.append(snapshot)
    return snapshots
