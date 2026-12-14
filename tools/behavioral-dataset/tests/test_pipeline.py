from datetime import timedelta

from feature_service.models import AuthenticationEvent

from sentinel_dataset.audit import validate
from sentinel_dataset.config import SimulationConfig
from sentinel_dataset.generator import generate, raw_events
from sentinel_dataset.parity import compare
from sentinel_dataset.pipeline import process_events


def test_canonical_processor_emits_one_snapshot_per_terminal_event(
    fixture_config: SimulationConfig,
) -> None:
    simulation = generate(fixture_config)
    result = process_events(raw_events(simulation))
    assert result.invalid_events == 0
    assert result.skipped_events == 0
    assert len(result.snapshots) == len(simulation.events)
    assert validate(result.snapshots, len(simulation.events)).status != "FAIL"


def test_password_mistake_success_transition_uses_real_processor(
    fixture_config: SimulationConfig,
) -> None:
    simulation = generate(fixture_config)
    result = process_events(raw_events(simulation))
    assert any(
        snapshot.account_transition_features.success_after_failure
        and snapshot.account_transition_features.recent_failure_count_before_success >= 1
        for snapshot in result.snapshots
    )


def test_semantic_parity_detects_equal_and_different_snapshots(
    fixture_config: SimulationConfig,
) -> None:
    events = list(raw_events(generate(fixture_config)))
    left = process_events(events).snapshots[-1]
    right = process_events(events).snapshots[-1]
    assert compare(left, right).passed
    changed = right.model_copy(update={"window_seconds": right.window_seconds + 1})
    result = compare(left, changed)
    assert not result.passed
    assert not result.window


def test_event_at_open_lower_window_boundary_is_excluded(
    fixture_config: SimulationConfig,
) -> None:
    events = list(raw_events(generate(fixture_config)))
    first = AuthenticationEvent.model_validate(events[0])
    later = dict(events[0])
    later["event_id"] = str(__import__("uuid").uuid4())
    later["occurred_at"] = (first.occurred_at + timedelta(minutes=5)).isoformat()
    later["ingested_at"] = later["occurred_at"]
    result = process_events([events[0], later])
    assert result.snapshots[-1].source_features.auth_attempt_count_5m == 1


def test_duplicate_snapshot_identity_is_an_integrity_failure(
    fixture_config: SimulationConfig,
) -> None:
    snapshots = process_events(raw_events(generate(fixture_config))).snapshots
    assert validate([*snapshots, snapshots[0]], len(snapshots) + 1).status == "FAIL"


def test_missing_pipeline_output_is_not_zero_activity(
    fixture_config: SimulationConfig,
) -> None:
    snapshots = process_events(raw_events(generate(fixture_config))).snapshots
    quality = validate(snapshots[:-1], len(snapshots))
    assert quality.status == "FAIL"
    assert quality.integrity["missing_pipeline_outputs"] == 1
