"""Synthetic executor/Consumer through actual Spring, sampler and collector code."""

from __future__ import annotations
import base64
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from functools import lru_cache
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from sentinel_dataset_v2.canonical import canonical_sha256, parse_utc
from sentinel_dataset_v2.constants import Availability as A, ViewType
from sentinel_dataset_v2.local_native_emission import (
    read_emission,
    project_local_coverage,
    _finite_poll_structure,
)
from sentinel_dataset_v2.feature_reducers import reduce_feature
from sentinel_dataset_v2.sealed import AssemblyError, digest, object_json
from sentinel_dataset_v2.telemetry import CanonicalTelemetryEvent
from test_local_native_emission import admission, binding, slot, T0, SCHEMAS

REPO = Path(__file__).resolve().parents[4]
WORK = REPO / ".tmp-dv2-resource-scheduler-20261109-a"
SCOPE = json.loads((WORK / "synthetic-scope.json").read_text())
PIN = (WORK / "synthetic-scope.sha256").read_text()


@pytest.fixture(autouse=True)
def validators(monkeypatch):
    monkeypatch.syspath_prepend(str(REPO / "tools/research-v2/f1-runtime-preflight"))


def b2_result(rows):
    import b2_collector
    from b2_synthetic import observer_assumptions
    from p1_synthetic import fixture

    bundle = {
        "schema_version": b2_collector.VERSION,
        "scope": SCOPE,
        "custody": fixture()[1]["custody"],
        "origin": "SYNTHETIC",
        "ledger": rows,
    }
    a, s = observer_assumptions(bundle)
    result, _ = b2_collector.project(bundle, a, s)
    return result


def b2_callback(directory, rows):
    return b2_result(rows)["local_mapping"] == "LOCAL_RECOMPUTED"


@lru_cache(maxsize=4)
def inputs(mode="normal"):
    import b1_producer, b2_collector

    result = []
    for role, schema in [
        ("PRODUCER", b1_producer.interval_schema()["properties"]["journal"]["items"]),
        ("COLLECTOR", b2_collector.schema()["properties"]["ledger"]["items"]),
    ]:
        root = WORK / ("synthetic-" + mode + "-qualified") / (role.lower() + "-facts")
        result.append(
            read_emission(
                root,
                {p.name: digest(p.read_bytes()) for p in root.iterdir()},
                {**binding(role), "scope": PIN},
                Draft202012Validator(schema).is_valid,
                native_root=root.parent / (role.lower() + "-native"),
                finite_polls=role == "COLLECTOR",
                validate_finite_b2=b2_callback if role == "COLLECTOR" else None,
            )
        )
    return tuple(result)


def resource_slot(mode="normal", target=False, last=False):
    s = replace(
        slot("SYSTEM_RESOURCE"),
        scope=PIN,
        cutoff=T0 + timedelta(seconds=180 if target else 60 if last else 120),
    )
    events = []
    for f in inputs(mode)[1].frames:
        if f["kind"] != "STORED":
            continue
        d = object_json(base64.b64decode(f["data"]["canonical_base64"]))
        if s.start <= parse_utc(d["event_time"]) < s.end:
            events.append(
                CanonicalTelemetryEvent(
                    d["collection_run_id"],
                    d["telemetry_source"],
                    d["event_id"],
                    parse_utc(d["event_time"]),
                    parse_utc(d["ingest_time"]),
                    d["availability"],
                    d["correlation"],
                    d["source_payload"],
                    d["source_payload_sha256"],
                )
            )
    unique = {}
    for event in events:
        assert event.event_id not in unique or unique[event.event_id] == event
        unique[event.event_id] = event
    return replace(s, events=tuple(unique.values()))


def project(s, mode="normal", p=None, c=None, target=False):
    oldp, oldc = inputs(mode)
    policy = replace(admission(), scope=PIN, sampler_schedule="resource-fixed-delay-v1")
    return project_local_coverage(
        p or oldp,
        c or oldc,
        admission=policy,
        admission_sha256=policy.sha256(),
        slots=(s,),
        schema_dir=SCHEMAS,
        decision_time=s.start if target else s.cutoff,
    )


def state(s, **kwargs):
    provider = project(s, **kwargs)
    return A.UNKNOWN if provider is None else provider(s).state


def test_actual_scheduler_service_receipt_and_existing_callback():
    s = resource_slot()
    coverage = project(s)(s)
    assert len(s.events) == 6 and coverage.state == A.OBSERVED and coverage.sampler_support_complete


def test_duplicate_keeps_original_uuid_bytes_and_first_ingest_offset():
    s = resource_slot("duplicate")
    provider = project(s, mode="duplicate")
    assert len(s.events) == 6 and provider(s).state == A.OBSERVED
    duplicate = [
        f["native"]
        for f in inputs("duplicate")[1].frames
        if f.get("native", {}).get("phase") == "STORE_DURABLE"
        and f["native"]["data"]["native_outcome"] == "DUPLICATE"
    ]
    assert (
        len(duplicate) == 1 and duplicate[0]["offset"] == 8 and duplicate[0]["data"]["offset"] == 7
    )


def test_service_path_never_changes_tenant_b2_refusal():
    c = inputs()[1]
    directory = next(
        f["_poll_directory"] for f in c.frames if f.get("native", {}).get("phase") == "DELIVERY"
    )
    rows = [f["native"] for f in c.frames if f.get("_poll_directory") == directory]
    result = b2_result(rows)
    assert (
        "B2_TENANT_UNRESOLVED" in result["diagnostics"] and result["local_mapping"] == "INCOMPLETE"
    )
    assert all(
        f["_b2_accepted"] is False and f["_service_accounted"] is True
        for f in c.frames
        if f.get("_poll_directory") == directory
    )


def test_actual_completion_precedes_next_due_and_differs_from_sample_end():
    complete = [
        f["data"]
        for f in inputs()[0].frames
        if f["kind"] == "SCHEDULER" and f["data"]["phase"] == "COMPLETED"
    ]
    assert len(complete) == 8
    assert all(parse_utc(d["completed_at"]) > parse_utc(d["sample_end"]) for d in complete)
    assert all(
        parse_utc(d["next_due"]) - parse_utc(d["completed_at"]) == timedelta(seconds=10)
        for d in complete
    )


def test_partial_metrics_preserved_even_when_scheduler_complete():
    s = resource_slot("partial")
    provider = project(s, mode="partial")
    assert provider(s).sampler_support_complete and provider(s).state == A.OBSERVED
    memory = reduce_feature(21, s, coverage=provider)
    assert memory.state == A.UNKNOWN and memory.value is None
    assert all(e.source_payload["metrics"]["heap_used_bytes"] is None for e in s.events)


def test_actual_failed_observation_remains_failed_collection():
    s = resource_slot("failed")
    assert state(s, mode="failed") == A.FAILED_COLLECTION


def test_last_context_not_repaired_by_post_D_checkpoint_and_closure():
    s = resource_slot(last=True)
    assert state(s) == A.UNKNOWN


def test_actual_target_uses_D_plus_180_separate_cutoff():
    s = resource_slot(target=True)
    assert state(s, target=True) == A.OBSERVED


@pytest.mark.parametrize(
    "kind", ["completion", "registration", "all", "missing_start", "missing_body"]
)
def test_missing_or_planned_only_evidence_is_not_observed(kind):
    s = resource_slot()
    p = deepcopy(inputs()[0])
    phases = {
        "completion": {"COMPLETED"},
        "registration": {"REGISTERED"},
        "all": set(),
        "missing_start": {"STARTED"},
        "missing_body": {"BODY_RETURNED"},
    }[kind]
    frames = tuple(
        f
        for f in p.frames
        if not (f["kind"] == "SCHEDULER" and (kind == "all" or f["data"]["phase"] in phases))
    )
    p = replace(p, frames=frames, snapshot_sha256=canonical_sha256(frames))
    try:
        assert state(s, p=p) == A.UNKNOWN
    except AssemblyError as error:
        assert str(error) == "LOCAL_SCHEDULER_PHASE_ORDER"


@pytest.mark.parametrize("field", ["instance_id", "schedule", "scheduler_id"])
def test_wrong_scheduler_binding_is_rejected(field):
    s = resource_slot()
    p = deepcopy(inputs()[0])
    f = next(f for f in p.frames if f["kind"] == "SCHEDULER")
    f["data"][field] = "f" * 64
    p = replace(p, snapshot_sha256=canonical_sha256(p.frames))
    with pytest.raises(AssemblyError, match="LOCAL_SCHEDULER"):
        project(s, p=p)


def test_service_cannot_be_replicated_to_tenant_view():
    s = replace(
        resource_slot(),
        view=ViewType.TENANT,
        tenant=binding("PRODUCER")["tenant"],
        view_entity_key=None,
    )
    with pytest.raises(AssemblyError, match="LOCAL_NATIVE_SLOT_SCOPE"):
        project(s)


@pytest.mark.parametrize("field", ["view", "source", "service", "basis", "store_records"])
def test_service_receipt_mismatch_is_rejected(field):
    frames = deepcopy(list(inputs()[1].frames))
    f = next(
        f
        for f in frames
        if f["kind"] == "POLL_B2" and f["data"].get("service_accounting", {}).get("store_records")
    )
    f["data"]["service_accounting"][field] = [] if field == "store_records" else "WRONG"
    with pytest.raises(AssemblyError, match="LOCAL_SERVICE_CLOSURE"):
        _finite_poll_structure(frames)


def test_no_service_receipt_does_not_reuse_negative_b2_as_success():
    s = resource_slot()
    c = deepcopy(inputs()[1])
    for f in c.frames:
        f.pop("_service_accounted", None)
    c = replace(c, snapshot_sha256=canonical_sha256(c.frames))
    assert state(s, c=c) == A.UNKNOWN


@pytest.mark.parametrize("field", ["collection_run_id", "schema_bundle_sha256", "offset"])
def test_service_accounting_does_not_override_unrelated_native_store_failure(field):
    frames = deepcopy(list(inputs()[1].frames))
    stored = next(
        f["native"]["data"] for f in frames if f.get("native", {}).get("phase") == "STORE_DURABLE"
    )
    stored[field] = 999 if field == "offset" else "f" * 64
    with pytest.raises(AssemblyError, match="LOCAL_SERVICE_STORE"):
        _finite_poll_structure(frames)


def test_service_canonical_bytes_must_match_actual_native_store_proof():
    s = resource_slot()
    c = deepcopy(inputs()[1])
    for f in c.frames:
        if f.get("native", {}).get("phase") == "STORE_DURABLE":
            f["native"]["data"]["file_sha256"] = "f" * 64
            break
    c = replace(c, snapshot_sha256=canonical_sha256(c.frames))
    with pytest.raises(AssemblyError, match="LOCAL_SERVICE_CANONICAL_BINDING"):
        project(s, c=c)


@pytest.mark.parametrize("late", [False, True])
def test_late_scheduler_completion_at_target_cutoff(late):
    s = resource_slot(target=True)
    p = deepcopy(inputs()[0])
    first = next(
        f
        for f in p.frames
        if f["kind"] == "SCHEDULER"
        and f["data"]["phase"] == "COMPLETED"
        and s.start <= parse_utc(f["data"]["due_at"]) < s.end
    )
    known = s.cutoff + timedelta(microseconds=int(late))
    for f in p.frames:
        if f["sequence"] >= first["sequence"]:
            f["known_at"] = known.isoformat().replace("+00:00", "Z")
    p = replace(p, snapshot_sha256=canonical_sha256(p.frames))
    assert state(s, p=p, target=True) == (A.UNKNOWN if late else A.OBSERVED)


def test_stopped_scheduler_before_bucket_end_is_not_continuous_observation():
    s = resource_slot()
    p = deepcopy(inputs()[0])
    stop = next(f for f in p.frames if f["kind"] == "SCHEDULER" and f["data"]["phase"] == "STOPPED")
    stop["known_at"] = (T0 + timedelta(seconds=30)).isoformat().replace("+00:00", "Z")
    p = replace(p, snapshot_sha256=canonical_sha256(p.frames))
    assert state(s, p=p) == A.UNKNOWN
