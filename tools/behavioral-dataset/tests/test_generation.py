from collections import Counter
from datetime import datetime
from ipaddress import ip_address, ip_network

import pytest
from feature_service.models import AuthenticationEvent
from pydantic import ValidationError

from sentinel_dataset.config import SimulationConfig, SizeClass, TenantPlan, WorkStyle
from sentinel_dataset.generator import generate
from sentinel_dataset.identities import deterministic_uuid, rng
from sentinel_dataset.models import DailyTenantState, EpisodeKind, SourceProfile, TenantProfile


def _logical_events(config: SimulationConfig) -> list[dict[str, object]]:
    return [item.event for item in generate(config).events]


def test_same_seed_produces_same_logical_events(fixture_config: SimulationConfig) -> None:
    assert _logical_events(fixture_config) == _logical_events(fixture_config)


def test_different_seed_changes_behavior(fixture_config: SimulationConfig) -> None:
    changed = fixture_config.model_copy(update={"seed": fixture_config.seed + 1})
    assert _logical_events(fixture_config) != _logical_events(changed)


def test_hierarchical_rng_is_independent_between_paths() -> None:
    unaffected_before = rng(91, "tenant-b", "day-2").random()
    tenant_a = rng(91, "tenant-a", "day-1")
    for _ in range(100):
        tenant_a.random()
    assert rng(91, "tenant-b", "day-2").random() == unaffected_before


def test_deterministic_identity_is_stable_and_collision_free() -> None:
    first = deterministic_uuid("v1", "tenant", "alpha")
    assert first == deterministic_uuid("v1", "tenant", "alpha")
    assert first != deterministic_uuid("v1", "tenant", "beta")


def test_profile_and_daily_state_constraints() -> None:
    tenant = TenantProfile(
        tenant_id=deterministic_uuid("v1", "tenant"),
        name="tenant",
        size_class=SizeClass.SMALL,
        work_style=WorkStyle.HYBRID,
        user_count=3,
        timezone="UTC",
        morning_hour=8,
    )
    DailyTenantState(
        tenant_id=tenant.tenant_id,
        day_index=0,
        activity_multiplier=0.5,
        mistake_multiplier=1,
        remote_multiplier=1.5,
        time_shift_minutes=0,
    )
    with pytest.raises(ValidationError):
        TenantPlan(
            name="bad",
            size_class=SizeClass.SMALL,
            work_style="FIELD",
            user_count=3,
        )


def test_only_reserved_documentation_addresses_are_generated(
    fixture_config: SimulationConfig,
) -> None:
    documentation = tuple(
        ip_network(cidr) for cidr in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    )
    simulation = generate(fixture_config)
    assert simulation.sources
    assert all(
        any(source.address in network for network in documentation) for source in simulation.sources
    )
    with pytest.raises(ValidationError):
        SourceProfile(
            source_id=deterministic_uuid("v1", "source"),
            tenant_id=simulation.tenants[0].tenant_id,
            kind="STABLE_REMOTE",
            address=ip_address("8.8.8.8"),
        )


def test_shared_nat_is_used_by_multiple_users(fixture_config: SimulationConfig) -> None:
    simulation = generate(fixture_config)
    account_keys_by_source: dict[str, set[str]] = {}
    for item in simulation.events:
        payload = item.event["payload"]
        assert isinstance(payload, dict)
        source = str(payload["source_ip"])
        account_keys_by_source.setdefault(source, set()).add(
            str(payload["account_correlation_key"])
        )
    assert max(map(len, account_keys_by_source.values())) > 1


def test_pilot_covers_every_benign_episode() -> None:
    config = SimulationConfig.model_validate(
        __import__("yaml").safe_load(
            (
                __import__("pathlib").Path(__file__).parents[1] / "configs" / "pilot-v1.yaml"
            ).read_text(encoding="utf-8")
        )
    )
    simulation = generate(config)
    coverage = Counter(item.episode for item in simulation.events)
    assert set(coverage) == set(EpisodeKind)
    assert all(event.occurred_at.tzinfo is not None for event in simulation.events)
    assert len({event.occurred_at.second for event in simulation.events}) >= 30
    assert simulation.events == sorted(
        simulation.events, key=lambda item: (item.occurred_at, str(item.event["event_id"]))
    )


def test_generated_events_match_feature_service_authentication_contract(
    fixture_config: SimulationConfig,
) -> None:
    for generated in generate(fixture_config).events:
        parsed = AuthenticationEvent.model_validate(generated.event)
        assert parsed.occurred_at.tzinfo is not None
        assert parsed.schema_version == 2


def test_config_rejects_naive_time_and_duplicate_tenants() -> None:
    plan = TenantPlan(
        name="duplicate",
        size_class=SizeClass.SMALL,
        work_style=WorkStyle.OFFICE_CENTRIC,
        user_count=2,
    )
    with pytest.raises(ValidationError):
        SimulationConfig(
            dataset_name="bad",
            dataset_version="bad",
            seed=1,
            simulation_start=datetime(2026, 1, 1),  # noqa: DTZ001 - negative validation fixture
            days=1,
            daily_login_probability=(0.5, 0.9),
            password_mistake_probability=(0, 0.1),
            tenants=[plan, plan],
        )


def test_config_forbids_secret_fields(fixture_config: SimulationConfig) -> None:
    raw = fixture_config.model_dump(mode="json")
    raw["jwt_secret"] = "must-not-be-accepted"
    with pytest.raises(ValidationError):
        SimulationConfig.model_validate(raw)


def test_unsupported_authentication_schema_version_is_rejected(
    fixture_config: SimulationConfig,
) -> None:
    raw = generate(fixture_config).events[0].event.copy()
    raw["schema_version"] = 3
    with pytest.raises(ValidationError):
        AuthenticationEvent.model_validate(raw)
