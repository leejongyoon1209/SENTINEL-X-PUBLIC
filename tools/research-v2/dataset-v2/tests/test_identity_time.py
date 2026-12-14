from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID

import pytest

from sentinel_dataset_v2.canonical import canonical_bytes, format_utc
from sentinel_dataset_v2.constants import ViewType
from sentinel_dataset_v2.identity import OpportunityIdentity, model_input_id
from sentinel_dataset_v2.time_contract import OpportunityTimes, half_open_overlap_seconds

DECISION = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
TENANT = UUID("00000000-0000-4000-8000-000000000001")


def identity() -> OpportunityIdentity:
    return OpportunityIdentity(
        tenant_scope=TENANT,
        view_type=ViewType.TENANT,
        view_entity_key=None,
        context_start=DECISION - timedelta(hours=1),
        decision_time=DECISION,
    )


def test_uuid_golden_vectors_and_order_stability() -> None:
    opportunity = identity().identifier()
    assert str(opportunity) == "1010667b-24fe-5459-b1d2-349c59ba58d6"
    assert (
        str(model_input_id(opportunity, "feature-spec-v2.0.0"))
        == "2abd747b-437c-53fa-84bd-adf7570c15da"
    )
    assert canonical_bytes({"z": 1, "a": 2}) == b'{"a":2,"z":1}'


def test_identity_has_no_truth_split_or_provenance() -> None:
    material = identity().material()
    assert not ({"truth", "split", "episode_id", "seed", "scenario"} & set(material))
    assert identity().identifier() == identity().identifier()


def test_identity_changes_with_structural_identity() -> None:
    changed = OpportunityIdentity(
        tenant_scope=TENANT,
        view_type=ViewType.TENANT,
        view_entity_key=None,
        context_start=DECISION,
        decision_time=DECISION + timedelta(hours=1),
    )
    assert changed.identifier() != identity().identifier()


def test_identity_changes_with_view_and_feature_spec() -> None:
    tenant_id = identity().identifier()
    source = OpportunityIdentity(
        tenant_scope=TENANT,
        view_type=ViewType.SOURCE,
        view_entity_key="source-v1:opaque",
        context_start=DECISION - timedelta(hours=1),
        decision_time=DECISION,
    ).identifier()
    assert source != tenant_id
    assert model_input_id(tenant_id, "feature-spec-v2.0.0") != model_input_id(
        tenant_id, "feature-spec-v2.0.1"
    )


def test_identity_material_serializes_optional_nulls_explicitly() -> None:
    material = identity().material()
    assert "anchor_kind" in material and material["anchor_kind"] is None
    assert "anchor_key" in material and material["anchor_key"] is None
    without_null = dict(material)
    del without_null["anchor_key"]
    assert canonical_bytes(material) != canonical_bytes(without_null)


def test_utc_normalization() -> None:
    eastern = DECISION.astimezone(timezone(timedelta(hours=9)))
    assert format_utc(eastern) == "2026-03-01T12:00:00.000000Z"
    equivalent = OpportunityIdentity(
        tenant_scope=TENANT,
        view_type=ViewType.TENANT,
        view_entity_key=None,
        context_start=(DECISION - timedelta(hours=1)).astimezone(timezone(timedelta(hours=9))),
        decision_time=eastern,
    )
    assert equivalent.identifier() == identity().identifier()


def test_half_open_boundaries() -> None:
    assert (
        half_open_overlap_seconds(
            DECISION,
            DECISION + timedelta(minutes=1),
            DECISION + timedelta(minutes=1),
            DECISION + timedelta(minutes=2),
        )
        == 0
    )
    assert (
        half_open_overlap_seconds(
            DECISION,
            DECISION + timedelta(minutes=1),
            DECISION + timedelta(seconds=59),
            DECISION + timedelta(minutes=2),
        )
        == 1
    )


def test_causal_window_exactly_60_nonoverlapping_buckets() -> None:
    times = OpportunityTimes.from_decision_time(DECISION)
    times.validate()
    buckets = times.context_bucket_starts()
    assert len(buckets) == 60
    assert buckets[0] == times.context_start
    assert buckets[-1] + timedelta(seconds=60) == times.context_end == times.target_start
    assert times.forecast_fixed_time == DECISION
    assert times.score_available_time == DECISION + timedelta(seconds=180)


def test_naive_timestamp_and_unaligned_decision_rejected() -> None:
    with pytest.raises(ValueError):
        OpportunityTimes.from_decision_time(datetime(2026, 1, 1))  # noqa: DTZ001
    with pytest.raises(ValueError):
        OpportunityTimes.from_decision_time(DECISION + timedelta(seconds=1))
