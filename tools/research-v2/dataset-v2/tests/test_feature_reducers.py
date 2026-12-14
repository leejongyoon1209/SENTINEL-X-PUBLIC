"""Synthetic coverage witnesses only; no runtime authority is established."""

from __future__ import annotations

import importlib
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from test_assembly import (
    APPLICABILITY,
    SCHEMAS,
    TENANT,
    D,
    documents,
    seal,
    split,
    update_original_hash,
)

from sentinel_dataset_v2.assembly import assemble_draft, write_draft
from sentinel_dataset_v2.canonical import format_utc, parse_utc
from sentinel_dataset_v2.constants import Availability as A
from sentinel_dataset_v2.constants import ViewType
from sentinel_dataset_v2.feature_reducers import candidate_plan, reduce_feature
from sentinel_dataset_v2.reduction import FeatureValue, ReconciledCoverage, ReductionSlot
from sentinel_dataset_v2.sealed import AssemblyError, read_sealed
from sentinel_dataset_v2.telemetry import CanonicalTelemetryEvent


def slot(position: int, *, empty: bool = False) -> ReductionSlot:
    doc = deepcopy(documents()[position // 4])
    source = doc["telemetry_source"]
    resource = source == "SYSTEM_RESOURCE"
    event = CanonicalTelemetryEvent(
        doc["collection_run_id"],
        source,
        doc["event_id"],
        parse_utc(doc["event_time"]),
        parse_utc(doc["ingest_time"]),
        "OBSERVED",
        doc["correlation"],
        doc["source_payload"],
        doc["source_payload_sha256"],
    )
    if resource:
        event.correlation["tenant_id"] = None
    return ReductionSlot(
        source,
        () if empty else (event,),
        D - timedelta(hours=1),
        D - timedelta(minutes=59),
        D,
        "a" * 64,
        None if resource else TENANT,
        ViewType.SERVICE if resource else ViewType.TENANT,
        ("account-v2", "run-epoch-001"),
        "OBSERVED",
        "nexus-hr" if resource else None,
    )


def synthetic_coverage(s: ReductionSlot) -> ReconciledCoverage:
    return ReconciledCoverage(
        s.binding(), s.identities(), A.OBSERVED if s.events else A.OBSERVED_EMPTY, "b" * 64, True
    )


CATALOG = frozenset({"/api/v2/reports/{reportId}"})


def run(position: int, s: ReductionSlot | None = None, **kwargs: Any) -> FeatureValue:
    return reduce_feature(
        position,
        slot(position) if s is None else s,
        coverage=synthetic_coverage,
        route_catalog=CATALOG,
        **kwargs,
    )


@pytest.mark.parametrize(
    ("position", "value"),
    list(
        enumerate(
            [
                1,
                0,
                1,
                1,
                1,
                128,
                2,
                1,
                1,
                0,
                100000,
                512,
                1,
                0,
                1,
                None,
                1,
                0,
                20000,
                0,
                0.25,
                0.125,
                0.1,
                None,
            ]
        )
    ),
)
def test_every_position_golden(position: int, value: float | None) -> None:
    result = run(position)
    assert result.value == value
    result.validate()
    if position == 15:
        assert result.reason == "APPLICATION_RECORD_COUNT_NOT_EMITTED"
    elif position == 23:
        assert result.state == A.NOT_INSTRUMENTED
    elif value == 0 and position in {1, 19}:
        assert result.state == A.OBSERVED_EMPTY
    else:
        assert result.state == A.OBSERVED


@pytest.mark.parametrize("position", range(24))
def test_empty_and_unknown_coverage(position: int) -> None:
    empty = slot(position, empty=True)
    result = run(position, empty)
    zero_positions = {0, 1, 3, 4, 5, 7, 8, 11, 12, 16, 19}
    assert result.value == (0 if position in zero_positions else None)
    unknown = reduce_feature(position, empty, route_catalog=CATALOG)
    assert unknown.value is None
    assert unknown.state in {A.UNKNOWN, A.NOT_INSTRUMENTED}


def changed(s: ReductionSlot, **payload: Any) -> ReductionSlot:
    e = replace(s.events[0], source_payload={**s.events[0].source_payload, **payload})
    return replace(s, events=(e,))


@pytest.mark.parametrize(
    ("position", "payload", "reason"),
    [
        (5, {"measurement_complete": False}, "INCOMPLETE_BYTE_MEASUREMENT"),
        (6, {"parameter_parse_state": "NOT_APPLICABLE"}, "PARAMETER_MEASUREMENT_UNAVAILABLE"),
        (9, {"status_code": None}, "STATUS_CLASS_UNAVAILABLE_OR_INCONSISTENT"),
        (
            9,
            {"status_code": 500, "status_class": "SUCCESS"},
            "STATUS_CLASS_UNAVAILABLE_OR_INCONSISTENT",
        ),
        (10, {"completion_state": "TIMEOUT"}, "EMPTY_DENOMINATOR"),
        (11, {"measurement_complete": False}, "INCOMPLETE_BYTE_MEASUREMENT"),
        (13, {"authorization_outcome": "UNKNOWN"}, "AUTHORIZATION_OUTCOME_UNAVAILABLE"),
        (14, {"business_outcome": "UNKNOWN"}, "BUSINESS_OUTCOME_UNAVAILABLE"),
        (17, {"db_outcome": "UNKNOWN"}, "DB_OUTCOME_UNAVAILABLE"),
        (18, {"latency_micros": None}, "REQUIRED_FIELD_INVALID"),
        (19, {"operation": "UPDATE", "rows_affected": None}, "REQUIRED_FIELD_INVALID"),
    ],
)
def test_field_missingness(position: int, payload: dict[str, Any], reason: str) -> None:
    result = run(position, changed(slot(position), **payload))
    assert result.value is None and result.reason == reason


def test_account_cardinality_and_catalog() -> None:
    s = slot(3)
    other = replace(
        s.events[0],
        event_id="10000000-0000-4000-8000-000000000099",
        correlation={**s.events[0].correlation, "account_key": "c" * 64},
    )
    assert run(3, replace(s, events=(*s.events, other))).value == 2
    no_key = replace(other, correlation={**other.correlation, "account_key": None})
    assert run(3, replace(s, events=(*s.events, no_key))).reason == "ACCOUNT_CONTEXT_UNAVAILABLE"
    assert (
        reduce_feature(7, slot(7), coverage=synthetic_coverage).reason
        == "APPROVED_ROUTE_CATALOG_UNAVAILABLE"
    )
    for route in ("/_unavailable", "/other"):
        assert run(7, changed(slot(7), route_template=route)).reason == "UNRESOLVED_ROUTE"


@pytest.mark.parametrize("mutation", ["end", "early", "late", "tenant", "duplicate", "source"])
def test_direct_reducer_guards(mutation: str) -> None:
    s = slot(0)
    e = s.events[0]
    if mutation == "end":
        e = replace(e, event_time=s.end)
    elif mutation == "early":
        e = replace(e, event_time=s.start - timedelta(microseconds=1))
    elif mutation == "late":
        e = replace(e, ingest_time=D + timedelta(microseconds=1))
    elif mutation == "tenant":
        e = replace(e, correlation={**e.correlation, "tenant_id": None})
    elif mutation == "source":
        e = replace(e, telemetry_source="DATABASE")
    events = (e, e) if mutation == "duplicate" else (e,)
    with pytest.raises(AssemblyError):
        run(0, replace(s, events=events))
    assert (
        run(0, replace(s, events=(replace(s.events[0], event_time=s.start, ingest_time=D),))).value
        == 1
    )


def test_reconciler_bindings_missingness_and_empty_contradiction() -> None:
    s = slot(0)
    decision = synthetic_coverage(s)
    for bad in (
        replace(decision, binding="c" * 64),
        replace(decision, identities=()),
        replace(decision, state=A.OBSERVED_EMPTY),
    ):

        def answer(_: ReductionSlot, current: ReconciledCoverage = bad) -> ReconciledCoverage:
            return current

        with pytest.raises(AssemblyError):
            reduce_feature(0, s, coverage=answer)
    missing = reduce_feature(0, s, coverage=lambda _: replace(decision, state=A.FAILED_COLLECTION))
    assert missing.state == A.FAILED_COLLECTION and missing.value is None
    empty = replace(s, events=())
    assert run(0, replace(empty, applicability="NOT_APPLICABLE")).state == A.NOT_APPLICABLE
    assert run(0, replace(empty, applicability="NOT_INSTRUMENTED")).state == A.NOT_INSTRUMENTED
    with pytest.raises(AssemblyError, match="APPLICABILITY_CONTRADICTION"):
        run(0, replace(s, applicability="NOT_APPLICABLE"))


def test_resource_quality_and_tenant_isolation() -> None:
    s = slot(20)
    assert (
        reduce_feature(
            20, s, coverage=lambda q: replace(synthetic_coverage(q), sampler_support_complete=False)
        ).reason
        == "SAMPLER_SUPPORT_UNPROVEN"
    )
    assert run(20, replace(s, view=ViewType.TENANT)).state == A.NOT_APPLICABLE
    assert run(20, changed(s, capacity_revision="different")).value == 0.25  # one explicit domain
    e = replace(
        s.events[0],
        event_id="10000000-0000-4000-8000-000000000098",
        source_payload={**s.events[0].source_payload, "capacity_revision": "other"},
    )
    assert (
        run(20, replace(s, events=(*s.events, e))).reason
        == "RESOURCE_CAPACITY_OR_INSTANCE_AMBIGUITY"
    )
    assert run(20, replace(s, view_entity_key="other-service")).value is None
    bad = deepcopy(s.events[0].source_payload)
    bad["metric_availability"]["cpu_ratio"] = "FAILED_COLLECTION"
    assert run(20, changed(s, **bad)).reason == "RESOURCE_METRIC_UNAVAILABLE"
    assert run(20, changed(s, **bad)).state == A.FAILED_COLLECTION


def test_existing_assembler_uses_candidate_and_deterministic_parquet(tmp_path: Path) -> None:
    root = tmp_path / "sealed"
    intake = read_sealed(root, SCHEMAS, seal(root))
    p = candidate_plan(coverage=synthetic_coverage, route_catalog=CATALOG)
    result = assemble_draft(
        intake,
        D,
        p,
        split(),
        environment="SYNTHETIC",
        capture_contract_version="SYNTHETIC",
        applicability=APPLICABILITY,
    )
    assert len(result.model_input["values"]) == 60
    assert len(result.model_input["values"][0]) == 24
    assert result.model_input["values"][0][3] == 1
    assert result.model_input["availability_masks"][0][20:] == ["NOT_APPLICABLE"] * 4
    assert result.model_input["values"][1][0] == 0
    assert result.model_input["availability_masks"][1][0] == "OBSERVED_EMPTY"
    assert all(not isinstance(v, (dict, str)) for row in result.model_input["values"] for v in row)
    unknown = assemble_draft(
        intake,
        D,
        candidate_plan(),
        split(),
        environment="SYNTHETIC",
        capture_contract_version="SYNTHETIC",
        applicability=APPLICABILITY,
    )
    assert all(v is None for row in unknown.model_input["values"] for v in row)
    first = write_draft(tmp_path / "one", result, intake, p, source_revision="a" * 64)
    second = write_draft(tmp_path / "two", result, intake, p, source_revision="a" * 64)
    assert first == second
    pq = importlib.import_module("pyarrow.parquet")
    relative = "model-inputs/behavioral-multivariate-v2.0.0/TENANT/part-00000.parquet"
    assert pq.read_table(tmp_path / "one" / relative).to_pylist() == [result.model_input]
    assert (tmp_path / "one" / relative).read_bytes() == (tmp_path / "two" / relative).read_bytes()
    assert result.opportunity["eligibility"] == "INELIGIBLE"
    with pytest.raises(ValueError, match="FROZEN feature"):
        assemble_draft(
            intake,
            D,
            p,
            split(),
            environment="S",
            capture_contract_version="S",
            applicability=APPLICABILITY,
            lifecycle_state="GENERATED",
        )


def test_candidate_actual_assembler_cutoffs_no_future_context_masks(tmp_path: Path) -> None:
    records = documents()
    for i, (event_offset, ingest_offset) in enumerate(((-1, 0.000001), (0, 180), (1, 180.000001))):
        event = deepcopy(records[0])
        event["event_id"] = f"10000000-0000-4000-8000-{i + 900:012}"
        event["event_time"] = format_utc(D + timedelta(seconds=event_offset))
        event["ingest_time"] = format_utc(D + timedelta(seconds=ingest_offset))
        update_original_hash(event)
        records.append(event)
    root = tmp_path / "sealed"
    intake = read_sealed(root, SCHEMAS, seal(root, records))
    result = assemble_draft(
        intake,
        D,
        candidate_plan(coverage=synthetic_coverage),
        split(),
        environment="SYNTHETIC",
        capture_contract_version="SYNTHETIC",
        applicability=APPLICABILITY,
    )
    assert result.model_input["values"][-1][0] == 0
    assert result.target["target_values"][0][0] == 1
    assert len(result.audit["excluded_events"]) == 2
    # Future arrivals cannot decide candidate context values OR availability masks.
    assert result.model_input["availability_masks"][-1][0] == "OBSERVED_EMPTY"


def test_resource_means_do_not_assume_six_samples_and_detect_overlap() -> None:
    s = slot(20)
    e = s.events[0]
    second_time = e.event_time + timedelta(seconds=10)
    p = deepcopy(e.source_payload)
    p["sample_start"] = format_utc(e.event_time)
    p["sample_end"] = format_utc(second_time)
    p["metrics"]["cpu_ratio"] = "0.500000"
    second = replace(
        e, event_id="10000000-0000-4000-8000-000000000777", event_time=second_time, source_payload=p
    )
    pair = replace(s, events=(e, second))
    assert run(20, pair).value == 0.375
    overlap = deepcopy(p)
    overlap["sample_start"] = format_utc(s.start)
    assert (
        run(20, replace(s, events=(e, replace(second, source_payload=overlap)))).reason
        == "RESOURCE_INTERVAL_CONFLICT"
    )


def test_native_null_tenant_resource_is_preserved_separately(tmp_path: Path) -> None:
    records = documents()
    records[-1]["correlation"]["tenant_id"] = None
    update_original_hash(records[-1])
    root = tmp_path / "sealed"
    intake = read_sealed(root, SCHEMAS, seal(root, records))
    assert len(intake.events) == 5 and len(intake.service_events) == 1
    assert intake.manifest["accepted_count"] == 6
    assert intake.service_events[0].correlation["tenant_id"] is None
    result = assemble_draft(
        intake,
        D,
        candidate_plan(coverage=synthetic_coverage),
        split(),
        environment="SYNTHETIC",
        capture_contract_version="SYNTHETIC",
        applicability=APPLICABILITY,
    )
    assert result.model_input["values"][0][20:] == [None] * 4
    assert result.audit["separate_service_events"][0]["reason"] == "NULL_TENANT_SERVICE_NOT_MERGED"
