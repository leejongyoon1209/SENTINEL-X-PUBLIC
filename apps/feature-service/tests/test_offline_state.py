from datetime import UTC, datetime, timedelta

from feature_service.processor import AuthenticationFeatureProcessor
from feature_service.state import OfflineAuthenticationStateStore

from .support import authentication_event, settings


def test_offline_adapter_uses_canonical_processor_semantics_without_wall_clock() -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    processor = AuthenticationFeatureProcessor(settings(), OfflineAuthenticationStateStore())
    first = processor.process(authentication_event(sequence=1, occurred_at=start), start)
    success = processor.process(
        authentication_event(
            sequence=2,
            occurred_at=start + timedelta(seconds=2),
            result="SUCCESS",
            failure_category=None,
        ),
        start + timedelta(seconds=2),
    )
    assert first.snapshot is not None
    assert success.snapshot is not None
    assert success.snapshot.source_features.auth_attempt_count_5m == 2
    assert success.snapshot.account_transition_features.success_after_failure is True


def test_offline_adapter_prunes_by_event_time_across_accelerated_days() -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    processor = AuthenticationFeatureProcessor(settings(), OfflineAuthenticationStateStore())
    processor.process(authentication_event(sequence=1, occurred_at=start), start)
    later = start + timedelta(days=7)
    outcome = processor.process(authentication_event(sequence=2, occurred_at=later), later)
    assert outcome.snapshot is not None
    assert outcome.snapshot.source_features.auth_attempt_count_5m == 1
