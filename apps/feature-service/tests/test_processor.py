from datetime import UTC, datetime, timedelta

import pytest

from feature_service.processor import AuthenticationFeatureProcessor

from .support import ReferenceStateStore, authentication_event, settings

NOW = datetime(2026, 8, 8, 4, 0, tzinfo=UTC)


def processor() -> tuple[AuthenticationFeatureProcessor, ReferenceStateStore]:
    store = ReferenceStateStore()
    return AuthenticationFeatureProcessor(settings(), store), store


def test_security_policy_rejection_is_observable_but_not_aggregated() -> None:
    service, store = processor()
    outcome = service.process(
        authentication_event(
            sequence=99,
            occurred_at=NOW,
            failure_category="REQUEST_REJECTED",
        ),
        NOW,
    )
    assert outcome.status == "SKIPPED"
    assert outcome.reason == "security_policy_rejection"
    assert outcome.snapshot is None
    assert store.events == {}


def test_source_tenant_formulas_and_bad_credentials_filtering() -> None:
    service, _ = processor()
    service.process(authentication_event(sequence=1, occurred_at=NOW), NOW)
    service.process(
        authentication_event(
            sequence=2,
            occurred_at=NOW + timedelta(seconds=1),
            failure_category="ACCOUNT_NOT_ELIGIBLE",
            account_index=2,
        ),
        NOW + timedelta(seconds=1),
    )
    outcome = service.process(
        authentication_event(
            sequence=3,
            occurred_at=NOW + timedelta(seconds=2),
            result="SUCCESS",
            failure_category=None,
            account_index=3,
        ),
        NOW + timedelta(seconds=2),
    )
    assert outcome.snapshot is not None
    source = outcome.snapshot.source_features
    assert source.auth_attempt_count_5m == 3
    assert source.failed_login_count_5m == 1
    assert source.successful_login_count_5m == 1
    assert source.unique_accounts_attempted_5m == 3
    assert source.unique_accounts_failed_5m == 1
    assert source.failure_rate_5m == pytest.approx(1 / 3)
    assert source.attempt_velocity_5m == pytest.approx(0.6)
    tenant = outcome.snapshot.tenant_features
    assert tenant.tenant_auth_attempt_count_5m == 3
    assert tenant.tenant_failed_login_count_5m == 1
    assert tenant.tenant_successful_login_count_5m == 1


def test_failure_to_success_transition_and_duplicate_idempotency() -> None:
    service, _ = processor()
    for sequence in range(1, 4):
        raw = authentication_event(
            sequence=sequence,
            occurred_at=NOW + timedelta(seconds=sequence),
        )
        service.process(raw, NOW + timedelta(seconds=sequence))
    success = authentication_event(
        sequence=4,
        occurred_at=NOW + timedelta(seconds=4),
        result="SUCCESS",
        failure_category=None,
    )
    first = service.process(success, NOW + timedelta(seconds=4))
    duplicate = service.process(success, NOW + timedelta(seconds=5))
    assert first.snapshot is not None
    assert duplicate.snapshot is not None
    assert first.snapshot.source_features.auth_attempt_count_5m == 4
    assert duplicate.snapshot.source_features.auth_attempt_count_5m == 4
    assert first.snapshot.event_id == duplicate.snapshot.event_id
    assert first.snapshot.account_transition_features.recent_failure_count_before_success == 3
    assert first.snapshot.account_transition_features.success_after_failure is True


def test_open_lower_window_boundary_and_event_time_ordering() -> None:
    service, _ = processor()
    for sequence, seconds_before in enumerate((301, 300, 299), start=1):
        occurred_at = NOW - timedelta(seconds=seconds_before)
        service.process(
            authentication_event(sequence=sequence, occurred_at=occurred_at), NOW
        )
    final = service.process(
        authentication_event(sequence=4, occurred_at=NOW, result="SUCCESS", failure_category=None),
        NOW,
    )
    assert final.snapshot is not None
    # (T - 300s, T]: -301 and the exact -300 boundary are excluded; -299 is included.
    assert final.snapshot.source_features.auth_attempt_count_5m == 2
    assert final.snapshot.source_features.failed_login_count_5m == 1


def test_late_stale_and_future_policies() -> None:
    service, store = processor()
    accepted = service.process(
        authentication_event(sequence=1, occurred_at=NOW - timedelta(seconds=350)), NOW
    )
    stale = service.process(
        authentication_event(sequence=2, occurred_at=NOW - timedelta(seconds=361)), NOW
    )
    future = service.process(
        authentication_event(sequence=3, occurred_at=NOW + timedelta(seconds=31)), NOW
    )
    assert accepted.status == "PROCESSED"
    assert stale.reason == "stale_event"
    assert future.reason == "future_event"
    assert len(store.events) == 1


def test_late_snapshot_excludes_events_later_than_its_event_time() -> None:
    service, _ = processor()
    service.process(authentication_event(sequence=1, occurred_at=NOW), NOW)
    late = service.process(
        authentication_event(sequence=2, occurred_at=NOW - timedelta(seconds=10)), NOW
    )
    assert late.snapshot is not None
    assert late.snapshot.source_features.auth_attempt_count_5m == 1


@pytest.mark.parametrize(
    ("mutation", "reason"),
    [
        ({"schema_version": 1}, "unsupported_schema_version"),
        ({"schema_name": "other.application-event"}, "unsupported_schema"),
        ({"event_type": "AUTHENTICATION_ATTEMPT"}, "non_terminal_event"),
        ({"event_type": "SESSION_CREATED"}, "non_terminal_event"),
        ({"event_type": "TOKEN_ISSUED"}, "non_terminal_event"),
    ],
)
def test_unsupported_events_do_not_mutate_state(mutation: dict[str, object], reason: str) -> None:
    service, store = processor()
    raw = authentication_event(sequence=1, occurred_at=NOW)
    raw.update(mutation)
    outcome = service.process(raw, NOW)
    assert outcome.reason == reason
    assert not store.events


def test_snapshot_uuid_is_stable_and_namespaced() -> None:
    service, _ = processor()
    raw = authentication_event(sequence=42, occurred_at=NOW)
    first = service.process(raw, NOW)
    second_service, _ = processor()
    second = second_service.process(raw, NOW)
    assert first.snapshot is not None
    assert second.snapshot is not None
    assert first.snapshot.event_id == second.snapshot.event_id
    assert first.snapshot.event_id != first.snapshot.source_event_id
