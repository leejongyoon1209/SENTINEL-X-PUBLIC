from datetime import UTC, datetime, timedelta

import pytest

from sentinel_dataset.attacks import CONDITIONS, generate_attack_episode
from sentinel_dataset.benchmark_models import AttackCondition, BenchmarkClass
from sentinel_dataset.config import SimulationConfig, SizeClass, TenantPlan, WorkStyle
from sentinel_dataset.generator import Simulation, generate
from sentinel_dataset.hard_negatives import SCENARIOS, generate_hard_negative
from sentinel_dataset.rule_validation import validate_episode


def attack_fixture() -> tuple[SimulationConfig, Simulation]:
    config = SimulationConfig(
        dataset_name="attack-fixture",
        dataset_version="attack-fixture-v1",
        seed=99101,
        simulation_start=datetime(2026, 3, 1, tzinfo=UTC),
        days=3,
        daily_login_probability=(0.8, 0.9),
        password_mistake_probability=(0.02, 0.05),
        max_remote_sources_per_tenant=10,
        tenants=[
            TenantPlan(
                name="attack-hybrid",
                size_class=SizeClass.LARGE,
                work_style=WorkStyle.HYBRID,
                user_count=20,
            )
        ],
    )
    return config, generate(config)


@pytest.mark.parametrize("condition", CONDITIONS, ids=lambda row: row.condition_id)
def test_attack_conditions_are_deterministic_and_rule_validated(
    condition: AttackCondition,
) -> None:
    config, raw_simulation = attack_fixture()
    simulation = raw_simulation
    typed_condition = next(row for row in CONDITIONS if row.condition_id == condition.condition_id)
    tenant = simulation.tenants[0]
    users = simulation.users
    sources = simulation.sources
    first = generate_attack_episode(
        config,
        typed_condition,
        tenant,
        users,
        sources,
        config.simulation_start + timedelta(days=1, hours=2),
        "BACKGROUND_FIXTURE",
        0,
        99201,
    )
    second = generate_attack_episode(
        config,
        typed_condition,
        tenant,
        users,
        sources,
        config.simulation_start + timedelta(days=1, hours=2),
        "BACKGROUND_FIXTURE",
        0,
        99201,
    )
    assert first.episode_id == second.episode_id
    assert [event.event for event in first.events] == [event.event for event in second.events]
    assert first.attack_end > first.attack_start
    assert len({event.event["event_id"] for event in first.events}) == len(first.events)
    validation = validate_episode(first, [])
    assert validation.accepted
    if typed_condition.benchmark_class == BenchmarkClass.KNOWN:
        assert typed_condition.expected_rule_id in validation.actual_rule_ids
    else:
        assert validation.actual_rule_ids == ()
        assert validation.rule_evasion_validated


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_hard_negatives_are_deterministic_benign_episodes(scenario: str) -> None:
    config, simulation = attack_fixture()
    tenant = simulation.tenants[0]
    users = simulation.users
    sources = simulation.sources
    first = generate_hard_negative(
        config,
        scenario,
        tenant,
        users,
        sources,
        config.simulation_start + timedelta(days=1),
        "BACKGROUND_FIXTURE",
        0,
        99301,
    )
    second = generate_hard_negative(
        config,
        scenario,
        tenant,
        users,
        sources,
        config.simulation_start + timedelta(days=1),
        "BACKGROUND_FIXTURE",
        0,
        99301,
    )
    assert first == second
    assert first.scenario_id == scenario
    assert first.end > first.start
    assert all("ATTACK" not in event.episode.value for event in first.events)


def test_overlay_does_not_mutate_background() -> None:
    config, simulation = attack_fixture()
    background = tuple(event.event.copy() for event in simulation.events)
    before = tuple(background)
    generate_attack_episode(
        config,
        CONDITIONS[0],
        simulation.tenants[0],
        simulation.users,
        simulation.sources,
        config.simulation_start + timedelta(days=1),
        "BACKGROUND_FIXTURE",
        0,
        99401,
    )
    assert background == before


def test_different_attack_seed_changes_identity() -> None:
    config, simulation = attack_fixture()
    common = (
        config,
        CONDITIONS[3],
        simulation.tenants[0],
        simulation.users,
        simulation.sources,
        config.simulation_start + timedelta(days=1),
        "BACKGROUND_FIXTURE",
        0,
    )
    assert generate_attack_episode(*common, 99501).episode_id != generate_attack_episode(
        *common, 99502
    ).episode_id
