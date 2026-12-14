from datetime import UTC, datetime, timedelta
from pathlib import Path

import pyarrow.parquet as pq
import pytest

from sentinel_dataset.benchmark_config import BenchmarkConfig
from sentinel_dataset.builder import hash_value
from sentinel_dataset.config import SimulationConfig, SizeClass, TenantPlan, WorkStyle
from sentinel_dataset.dataset_card import render_dataset_card
from sentinel_dataset.generator import Simulation, generate
from sentinel_dataset.sequences import build_sequences
from sentinel_dataset.splits import audit_split_policy, create_split_policy, split_manifest


def benchmark_fixture() -> tuple[BenchmarkConfig, Simulation]:
    plans = [
        TenantPlan(
            name=f"benchmark-{index:02d}",
            size_class=list(SizeClass)[index % 3],
            work_style=list(WorkStyle)[(index // 3) % 3],
            user_count=2,
        )
        for index in range(60)
    ]
    config = BenchmarkConfig(
        simulation=SimulationConfig(
            dataset_name="behavioral-auth-v1-fixture",
            dataset_version="behavioral-auth-v1-fixture",
            seed=88101,
            simulation_start=datetime(2026, 4, 1, tzinfo=UTC),
            days=35,
            daily_login_probability=(0.8, 0.9),
            password_mistake_probability=(0.02, 0.04),
            tenants=plans,
        ),
        attack_seed=88201,
        hard_negative_seed=88301,
    )
    return config, generate(config.simulation)


def test_split_policy_is_chronological_and_entity_isolated() -> None:
    config, simulation = benchmark_fixture()
    policy = create_split_policy(config, simulation.tenants)
    audit = audit_split_policy(config, policy)
    assert all(audit.values())
    development = simulation.tenants[0]
    holdout = simulation.tenants[-1]
    assert policy.base_split(development.tenant_id, policy.start) == "TRAIN_BENIGN"
    assert (
        policy.base_split(development.tenant_id, policy.train_end)
        == "VALIDATION_BENIGN"
    )
    assert (
        policy.base_split(development.tenant_id, policy.validation_end)
        == "TEST_FUTURE_BENIGN"
    )
    assert policy.base_split(holdout.tenant_id, policy.start) == "TEST_HOLDOUT_BENIGN"


def test_split_manifest_forbids_attack_training_and_calibration() -> None:
    config, simulation = benchmark_fixture()
    policy = create_split_policy(config, simulation.tenants)
    manifest = split_manifest(config, policy)
    assert manifest["training_attack_count"] == 0
    assert manifest["threshold_calibration_attack_count"] == 0
    assert manifest["rule_evasion_in_calibration"] is False
    assert manifest["sequence_horizons"] == [6, 12, 24]


def test_pilot_or_overlapping_generation_seed_is_rejected() -> None:
    config, _ = benchmark_fixture()
    raw = config.model_dump()
    raw["attack_seed"] = raw["simulation"]["seed"]
    with pytest.raises(ValueError, match="seeds must be isolated"):
        BenchmarkConfig.model_validate(raw)
    raw = config.model_dump()
    raw["pilot_seeds"] = [raw["simulation"]["seed"]]
    with pytest.raises(ValueError, match="Pilot seeds"):
        BenchmarkConfig.model_validate(raw)


@pytest.mark.parametrize("horizon", [6, 12, 24])
def test_sequence_indexes_preserve_order_zero_state_and_split_boundary(
    tmp_path: Path, horizon: int
) -> None:
    config, simulation = benchmark_fixture()
    policy = create_split_policy(config, simulation.tenants)
    tenant = simulation.tenants[0]
    rows: list[dict[str, object]] = [
        {
            "tenant_id": str(tenant.tenant_id),
            "window_start": policy.start + timedelta(minutes=5 * index),
            "data_state": "NO_ACTIVITY" if index % 2 else "OBSERVED",
            "tenant_auth_attempt_count_5m": int(index % 2 == 0),
        }
        for index in range(30)
    ]
    counts = build_sequences(
        config.simulation.dataset_version,
        "tenant",
        rows,
        (horizon,),
        policy,
        [],
        [],
        tmp_path / "sequences",
    )
    assert counts[f"tenant_{horizon}"] == 31 - horizon
    indexes = pq.read_table(  # type: ignore[no-untyped-call]
        tmp_path / "sequences" / "tenant" / f"horizon-{horizon}-index.parquet"
    ).to_pylist()
    assert all(row["base_split"] == "TRAIN_BENIGN" for row in indexes)
    assert all(row["last_feature_row"] - row["first_feature_row"] == horizon - 1 for row in indexes)


def test_sequence_builder_does_not_impute_a_missing_window(tmp_path: Path) -> None:
    config, simulation = benchmark_fixture()
    policy = create_split_policy(config, simulation.tenants)
    tenant = simulation.tenants[0]
    rows: list[dict[str, object]] = [
        {
            "tenant_id": str(tenant.tenant_id),
            "window_start": policy.start + timedelta(minutes=5 * index),
            "data_state": "NO_ACTIVITY",
        }
        for index in (0, 1, 3, 4, 5, 6)
    ]
    counts = build_sequences(
        config.simulation.dataset_version,
        "tenant",
        rows,
        (3,),
        policy,
        [],
        [],
        tmp_path / "sequences",
    )
    assert counts["tenant_3"] == 2


def test_dataset_card_and_fingerprint_are_stable() -> None:
    config, _ = benchmark_fixture()
    fingerprint = hash_value({"config": config.model_dump(mode="json")})
    assert fingerprint == hash_value({"config": config.model_dump(mode="json")})
    card = render_dataset_card(config, fingerprint, "rule-hash", "PASS")
    assert "not claimed" in card
    assert "zero rule detections" in card
    assert "does not itself prove ML" in card
