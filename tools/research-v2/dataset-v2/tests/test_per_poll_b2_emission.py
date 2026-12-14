"""Actual collector/listener JVM path; synthetic Consumer and broker assumptions only."""

from __future__ import annotations

import base64
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from functools import lru_cache
import json
from pathlib import Path
import shutil

import pytest
from jsonschema import Draft202012Validator

from sentinel_dataset_v2.canonical import canonical_sha256, parse_utc
from sentinel_dataset_v2.constants import Availability as A, PRIMARY_TELEMETRY_SOURCES
from sentinel_dataset_v2.local_native_emission import (
    _finite_poll_structure,
    project_local_coverage,
    read_emission,
)
from sentinel_dataset_v2.sealed import AssemblyError, digest, object_json
from sentinel_dataset_v2.telemetry import CanonicalTelemetryEvent
from test_local_native_emission import binding, admission, slot, T0, SCHEMAS

REPO = Path(__file__).resolve().parents[4]
WORK = REPO / ".tmp-dv2-per-poll-b2-20261109-a"
SCOPE = json.loads((WORK / "synthetic-scope.json").read_text())
SCOPE_HASH = (WORK / "synthetic-scope.sha256").read_text()


@pytest.fixture(autouse=True)
def existing_verifiers(monkeypatch):
    monkeypatch.syspath_prepend(str(REPO / "tools/research-v2/f1-runtime-preflight"))


def existing_b2(directory, rows):
    # These assumptions are TEST ONLY. Runtime must supply its own admitted anchors/snapshots.
    import b2_collector
    from b2_synthetic import observer_assumptions
    from p1_synthetic import fixture

    bundle = {
        "schema_version": b2_collector.VERSION,
        "origin": "SYNTHETIC",
        "scope": SCOPE,
        "custody": fixture()[1]["custody"],
        "ledger": rows,
    }
    anchor, snapshots = observer_assumptions(bundle)
    finding, _ = b2_collector.project(bundle, anchor, snapshots)
    if finding["diagnostics"]:
        assert {r.get("telemetry_source") for r in rows if r["phase"] == "DELIVERY"} == {
            "SYSTEM_RESOURCE"
        }
        assert finding["diagnostics"] == [
            "B2_TENANT_UNRESOLVED",
            "P2_DISPOSITION_HISTORY_INCOMPLETE",
        ]
    assert finding["runtime_status"] == "NOT_RUNTIME_QUALIFIED"
    return finding["local_mapping"] == "LOCAL_RECOMPUTED"


@lru_cache
def inputs():
    import b1_producer, b2_collector

    result = []
    for role, schema in (
        ("PRODUCER", b1_producer.interval_schema()["properties"]["journal"]["items"]),
        ("COLLECTOR", b2_collector.schema()["properties"]["ledger"]["items"]),
    ):
        root = WORK / "synthetic-normal-final" / (role.lower() + "-facts")
        expected = {**binding(role), "scope": SCOPE_HASH}
        result.append(
            read_emission(
                root,
                {p.name: digest(p.read_bytes()) for p in root.iterdir()},
                expected,
                Draft202012Validator(schema).is_valid,
                native_root=root.parent / (role.lower() + "-native"),
                finite_polls=role == "COLLECTOR",
                validate_finite_b2=existing_b2 if role == "COLLECTOR" else None,
            )
        )
    return tuple(result)


def actual_slot(source, empty=False, target=False):
    s = replace(slot(source, empty=empty, target=target), scope=SCOPE_HASH)
    events = []
    if not empty:
        for f in inputs()[1].frames:
            if f["kind"] != "STORED":
                continue
            d = object_json(base64.b64decode(f["data"]["canonical_base64"]))
            if d["telemetry_source"] == source:
                events.append(
                    CanonicalTelemetryEvent(
                        d["collection_run_id"],
                        source,
                        d["event_id"],
                        parse_utc(d["event_time"]),
                        parse_utc(d["ingest_time"]),
                        d["availability"],
                        d["correlation"],
                        d["source_payload"],
                        d["source_payload_sha256"],
                    )
                )
    return replace(s, events=tuple(events))


def project(s, c=None):
    p, original = inputs()
    policy = replace(admission(), scope=SCOPE_HASH)
    return project_local_coverage(
        p,
        c or original,
        admission=policy,
        admission_sha256=policy.sha256(),
        slots=(s,),
        schema_dir=SCHEMAS,
        decision_time=s.start if s.cutoff != T0 + timedelta(seconds=120) else s.cutoff,
    )


@pytest.mark.parametrize("source", PRIMARY_TELEMETRY_SOURCES)
def test_actual_five_consumers_listeners_store_and_finite_b2_to_callback(source):
    s = actual_slot(source)
    provider = project(s)
    assert provider(s).state == (A.UNKNOWN if source == "SYSTEM_RESOURCE" else A.OBSERVED)


@pytest.mark.parametrize("source", PRIMARY_TELEMETRY_SOURCES)
def test_idle_requires_producer_and_collector_interval_not_empty_poll_alone(source):
    s = actual_slot(source, empty=True, target=True)
    provider = project(s)
    assert provider(s).state == (A.UNKNOWN if source == "SYSTEM_RESOURCE" else A.OBSERVED_EMPTY)


@pytest.mark.parametrize("source", PRIMARY_TELEMETRY_SOURCES)
def test_post_D_closure_cannot_upgrade_last_context(source):
    s = actual_slot(source, empty=True)
    assert project(s) is None


def test_actual_children_keep_native_sequence_uuid_bytes_and_global_bounds():
    _, c = inputs()
    native = [f for f in c.frames if f["kind"] == "NATIVE"]
    closed = [f for f in c.frames if f["kind"] == "POLL_B2" and f["data"]["phase"] == "CLOSED"]
    assert len(closed) == 25  # five polls on each of five actual Consumer wrappers
    assert sum(f["native"].get("phase") == "DELIVERY" for f in native) == 6
    assert len(native) <= 4096 and len(c.frames) <= 4096
    assert len({f["native"]["ledger_id"] for f in native}) == 25
    assert all(f["data"]["commit"] == "UNVERIFIED" for f in closed)


@pytest.mark.parametrize(
    "mutation,code",
    [
        ("missing_closure", "LOCAL_NATIVE_POLL_INCOMPLETE"),
        ("ownership", "LOCAL_NATIVE_POLL_BINDING"),
        ("wrong_range", "LOCAL_NATIVE_POLL_INTERVALS"),
        ("count", "LOCAL_NATIVE_POLL_ACCOUNTING"),
        ("wire", "LOCAL_NATIVE_POLL_WIRE"),
        ("cursor", "LOCAL_NATIVE_POLL_BINDING"),
    ],
)
def test_composition_mutations_are_rejected_before_coverage(mutation, code):
    frames = deepcopy(list(inputs()[1].frames))
    boundaries = [f for f in frames if f["kind"] == "POLL_B2"]
    data = next(
        f
        for f in boundaries
        if f["data"]["phase"] == "RETURNED" and f["data"]["received_count"] > 0
    )
    if mutation == "missing_closure":
        frames.remove(next(f for f in boundaries if f["data"]["phase"] == "CLOSED"))
    if mutation == "ownership":
        data["data"]["ownership"] = "f" * 64
    if mutation == "wrong_range":
        for f in boundaries:
            if f["data"]["poll_id"] == data["data"]["poll_id"] and "after" in f["data"]:
                f["data"]["after"][0]["position"] = 2
        next(
            f
            for f in frames
            if f["kind"] == "POLL" and f["data"].get("poll_id") == data["data"]["poll_id"]
        )["data"]["positions"][0]["position"] = 2
    if mutation == "count":
        data["data"]["received_count"] += 1
    if mutation == "wire":
        next(
            f
            for f in frames
            if f["kind"] == "POLL" and f["data"].get("poll_id") == data["data"]["poll_id"]
        )["data"]["received"][0]["raw_sha256"] = "e" * 64
    if mutation == "cursor":
        data["data"]["before"][0]["position"] = 9
    with pytest.raises(AssemblyError, match=code):
        _finite_poll_structure(frames)


def test_existing_b2_rejects_ack_unknown_in_actual_native_rows():
    import b2_collector
    from b2_synthetic import observer_assumptions
    from p1_synthetic import fixture

    c = inputs()[1]
    directory = next(
        f["_poll_directory"] for f in c.frames if f.get("native", {}).get("phase") == "DELIVERY"
    )
    rows = deepcopy([f["native"] for f in c.frames if f.get("_poll_directory") == directory])
    next(r for r in rows if r["phase"] == "ACK_RETURNED")["phase"] = "ACK_UNKNOWN"
    bundle = {
        "schema_version": b2_collector.VERSION,
        "origin": "SYNTHETIC",
        "scope": SCOPE,
        "custody": fixture()[1]["custody"],
        "ledger": rows,
    }
    a, s = observer_assumptions(bundle)
    finding, _ = b2_collector.project(bundle, a, s)
    assert "B2_ACK_OR_PROCESSING_UNCONFIRMED" in finding["diagnostics"]


def test_no_b2_callback_or_legacy_implicit_fallback():
    import b2_collector

    root = WORK / "synthetic-normal-final/collector-facts"
    pins = {p.name: digest(p.read_bytes()) for p in root.iterdir()}
    for finite, code in [
        (False, "LOCAL_NATIVE_FINITE_OPT_IN_REQUIRED"),
        (True, "LOCAL_NATIVE_FINITE_VALIDATOR_REQUIRED"),
    ]:
        with pytest.raises(AssemblyError, match=code):
            read_emission(
                root,
                pins,
                {**binding("COLLECTOR"), "scope": SCOPE_HASH},
                Draft202012Validator(
                    b2_collector.schema()["properties"]["ledger"]["items"]
                ).is_valid,
                native_root=root.parent / "collector-native",
                finite_polls=finite,
            )


def test_original_snapshot_mutation_cannot_be_hidden_by_projection():
    c = deepcopy(inputs()[1])
    c.frames[0]["known_at"] = "2026-09-01T09:00:00Z"
    with pytest.raises(AssemblyError, match="LOCAL_NATIVE_SNAPSHOT_CHANGED"):
        project(actual_slot("AUTH"), c)


@pytest.mark.parametrize("late", [False, True])
def test_target_closure_at_D_plus_180_inclusive_or_one_microsecond_late(late):
    s = actual_slot("AUTH", empty=True, target=True)
    c = deepcopy(inputs()[1])
    # Synthetic delay of the last relevant poll's closure, not a backdated observation.
    matching = [
        f["data"]["poll_id"]
        for f in c.frames
        if f["kind"] == "POLL"
        and parse_utc(f["known_at"]) >= s.end
        and any(p["topic"].endswith(".auth") for p in f["data"]["positions"])
    ]
    closure = next(
        f
        for f in c.frames
        if f["kind"] == "POLL_B2"
        and f["data"]["phase"] == "CLOSED"
        and f["data"]["poll_id"] == matching[0]
    )
    known = s.cutoff + timedelta(microseconds=int(late))
    for f in c.frames:
        if f["sequence"] >= closure["sequence"]:
            f["known_at"] = known.isoformat().replace("+00:00", "Z")
    c = replace(c, snapshot_sha256=canonical_sha256(c.frames))
    provider = project(s, c)
    if late:
        assert provider is None or provider(s).state == A.UNKNOWN
    else:
        assert provider(s).state == A.OBSERVED_EMPTY


def test_negative_original_b2_result_does_not_become_local_positive():
    s = actual_slot("AUTH")
    c = deepcopy(inputs()[1])
    for f in c.frames:
        if f.get("native", {}).get("phase") == "ENROLLED":
            f["_b2_accepted"] = False
    c = replace(c, snapshot_sha256=canonical_sha256(c.frames))
    provider = project(s, c)
    assert provider is None or provider(s).state == A.UNKNOWN


@pytest.mark.parametrize("mutation", ["changed", "missing", "extra_child", "unsealed_tail"])
def test_finite_master_corruption_or_extra_tail_is_rejected(tmp_path, mutation):
    import b2_collector

    root = WORK / "synthetic-normal-final/collector-facts"
    master = tmp_path / "masters"
    shutil.copytree(root.parent / "collector-native", master)  # new synthetic scratch ONLY
    first = sorted(master.glob("poll-*/*.json"))[0]
    if mutation == "changed":
        first.write_bytes(b"CORRUPT")
    elif mutation == "missing":
        first.unlink()
    elif mutation == "extra_child":
        (master / "poll-999999").mkdir()
    else:
        (first.parent / "999999.json").write_bytes(b"UNSEALED")
    with pytest.raises(AssemblyError, match="LOCAL_NATIVE_MASTER"):
        read_emission(
            root,
            {p.name: digest(p.read_bytes()) for p in root.iterdir()},
            {**binding("COLLECTOR"), "scope": SCOPE_HASH},
            Draft202012Validator(b2_collector.schema()["properties"]["ledger"]["items"]).is_valid,
            native_root=master,
            finite_polls=True,
            validate_finite_b2=existing_b2,
        )
