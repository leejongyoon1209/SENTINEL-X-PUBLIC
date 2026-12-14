from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from sentinel_dataset.attacks import CONDITIONS, generate_attack_episode
from sentinel_dataset.benchmark_builder import _episode_label, _write_parquet
from sentinel_dataset.benchmark_models import AttackEpisode, BenchmarkClass
from sentinel_dataset.config import SimulationConfig, SizeClass, TenantPlan, WorkStyle
from sentinel_dataset.freeze import FreezeState, transition
from sentinel_dataset.generator import generate
from sentinel_dataset.pipeline import process_events
from sentinel_dataset.rule_validation import validate_episode
from sentinel_dataset.sequences import _ParquetBatchWriter
from sentinel_dataset.shortcut_audit import distribution_audit, shortcut_audit


def _episode(condition_index: int, seed: int = 77601) -> AttackEpisode:
    config = SimulationConfig(
        dataset_name="audit-fixture",
        dataset_version="audit-fixture-v1",
        seed=77101,
        simulation_start=datetime(2026, 3, 1, tzinfo=UTC),
        days=3,
        daily_login_probability=(0.8, 0.9),
        password_mistake_probability=(0.02, 0.05),
        max_remote_sources_per_tenant=10,
        tenants=[
            TenantPlan(
                name="audit-hybrid",
                size_class=SizeClass.LARGE,
                work_style=WorkStyle.HYBRID,
                user_count=20,
            )
        ],
    )
    simulation = generate(config)
    episode = generate_attack_episode(
        config,
        CONDITIONS[condition_index],
        simulation.tenants[0],
        simulation.users,
        simulation.sources,
        config.simulation_start + timedelta(days=1),
        "BACKGROUND_FIXTURE",
        0,
        seed,
    )
    return episode


def test_rule_evasion_rejects_a_candidate_when_any_rule_fires() -> None:
    known = _episode(0)
    evasion_condition = known.condition.model_copy(
        update={
            "condition_id": "E_TEST_WRONG_RULE",
            "benchmark_class": BenchmarkClass.RULE_EVASION,
            "expected_rule_id": None,
        }
    )
    candidate = known.model_copy(update={"condition": evasion_condition})
    validation = validate_episode(candidate, [])
    assert not validation.accepted
    assert validation.rejection_reason == "UNEXPECTED_RULE_FIRED"
    assert validation.actual_rule_ids


def test_known_candidate_rejects_when_expected_rule_does_not_fire() -> None:
    evasion = _episode(3)
    known_condition = evasion.condition.model_copy(
        update={
            "condition_id": "K_TEST_MISSING_RULE",
            "benchmark_class": BenchmarkClass.KNOWN,
            "expected_rule_id": "CREDENTIAL_STUFFING_CONCENTRATED_V1",
        }
    )
    candidate = evasion.model_copy(update={"condition": known_condition})
    validation = validate_episode(candidate, [])
    assert not validation.accepted
    assert validation.rejection_reason == "EXPECTED_RULE_DID_NOT_FIRE"


@pytest.mark.parametrize(
    ("condition_index", "source_bounds"),
    [(3, (1, 1)), (4, (3, 6)), (5, (1, 3)), (6, (1, 1)), (7, (5, 10)), (8, (6, 10))],
)
def test_evasion_parameter_envelopes(
    condition_index: int, source_bounds: tuple[int, int]
) -> None:
    episode = _episode(condition_index, 77800 + condition_index)
    source_count = int(episode.parameters["source_count"])
    assert source_bounds[0] <= source_count <= source_bounds[1]
    assert int(episode.parameters["duration_seconds"]) > 0
    assert validate_episode(episode, []).accepted


def test_jittered_slow_interarrival_is_bounded_and_not_periodic() -> None:
    episode = _episode(6)
    times = [event.occurred_at for event in episode.events]
    gaps = [(right - left).total_seconds() for left, right in pairwise(times)]
    assert all(45 <= gap <= 240 for gap in gaps)
    assert len(set(gaps)) > 3


def test_shortcut_and_distribution_audits_are_diagnostic_only() -> None:
    evasion = _episode(3)
    known = _episode(0)
    events = [*(event.event for event in evasion.events), *(event.event for event in known.events)]
    snapshots = process_events(events).snapshots
    groups = {
        str(event.event["event_id"]): "TEST_EVASION" for event in evasion.events
    }
    groups.update(
        {str(event.event["event_id"]): "TEST_HARD_NEGATIVE" for event in known.events}
    )
    shortcut = shortcut_audit(snapshots, groups)
    distributions = distribution_audit(snapshots, groups)
    assert shortcut["diagnostic_only"] is True
    assert shortcut["ml_performance_claim"] is False
    assert "failure_rate_5m" in distributions["TEST_EVASION"]


def test_freeze_lifecycle_is_one_way_and_frozen_is_immutable() -> None:
    assert transition(FreezeState.GENERATING, FreezeState.VALIDATING) == FreezeState.VALIDATING
    assert transition(FreezeState.VALIDATING, FreezeState.FROZEN) == FreezeState.FROZEN
    with pytest.raises(ValueError, match="invalid Dataset v1 lifecycle"):
        transition(FreezeState.FROZEN, FreezeState.GENERATING)


def test_large_deterministic_seed_is_losslessly_packaged(tmp_path: Path) -> None:
    episode = _episode(0, 2**63 + 7)
    validation = validate_episode(episode, [])
    row = _episode_label(episode, validation)
    assert row["generation_seed"] == str(episode.generation_seed)
    _write_parquet(tmp_path / "episode.parquet", [row])


def test_parquet_batches_keep_nullable_label_schema(tmp_path: Path) -> None:
    path = tmp_path / "labels.parquet"
    writer = _ParquetBatchWriter(
        path,
        batch_size=1,
        schema=pa.schema([("episode_id", pa.string()), ("distance", pa.float64())]),
    )
    writer.append({"episode_id": "episode-1", "distance": 5.0})
    writer.append({"episode_id": None, "distance": None})
    writer.close()
    assert pq.read_table(path).to_pylist() == [  # type: ignore[no-untyped-call]
        {"episode_id": "episode-1", "distance": 5.0},
        {"episode_id": None, "distance": None},
    ]
