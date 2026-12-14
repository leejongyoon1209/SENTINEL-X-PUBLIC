"""Actual JVM-produced synthetic local evidence only; no existing raw/readiness."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from sentinel_dataset_v2.canonical import canonical_bytes, parse_utc
from sentinel_dataset_v2.constants import PRIMARY_TELEMETRY_SOURCES, ViewType
from sentinel_dataset_v2.constants import Availability as A
from sentinel_dataset_v2.feature_reducers import reduce_feature
from sentinel_dataset_v2.local_asof_coverage import LocalAdmission
from sentinel_dataset_v2.local_native_emission import (
    NativeEmission,
    project_local_coverage,
    read_emission,
)
from sentinel_dataset_v2.reduction import ReductionSlot
from sentinel_dataset_v2.sealed import AssemblyError, digest, object_json
from sentinel_dataset_v2.telemetry import CanonicalTelemetryEvent

REPO = Path(__file__).resolve().parents[4]
WORK = REPO / ".tmp-dv2-local-emission-20261109-a"
SCHEMAS = REPO / "packages/event-schemas/schemas"
T0 = datetime(2026, 9, 1, 10, tzinfo=UTC)
RUN = "90000000-0000-4000-8000-000000000001"
TENANT = "11111111-1111-4111-8111-111111111111"


@pytest.fixture(autouse=True)
def native_validators(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(REPO / "tools/research-v2/f1-runtime-preflight"))


def binding(role: str) -> dict:
    return {
        "role": role,
        "runId": RUN,
        "tenant": TENANT,
        "scope": "c" * 64,
        "boot": (
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
            if role == "PRODUCER"
            else "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        ),
        "writer": role.lower() + "-incarnation",
        "clock": "lab-clock",
        "service": "nexus-hr",
        "epochs": {
            s.upper(): s + "-v2:run-epoch-001" for s in ("source", "actor", "account", "instance")
        },
    }


@lru_cache(maxsize=6)
def inputs(mode: str = "normal") -> tuple[NativeEmission, NativeEmission]:
    import b1_producer
    import b2_collector

    result = []
    for role, schema in (
        ("PRODUCER", b1_producer.interval_schema()["properties"]["journal"]["items"]),
        ("COLLECTOR", b2_collector.schema()["properties"]["ledger"]["items"]),
    ):
        root = WORK / f"synthetic-{mode}-v6" / (role.lower() + "-facts")
        assert root.is_dir(), "JVM synthetic fixture must finish before these tests"
        pins = {p.name: digest(p.read_bytes()) for p in root.iterdir()}
        result.append(
            read_emission(
                root,
                pins,
                binding(role),
                Draft202012Validator(schema).is_valid,
                native_root=root.parent / (role.lower() + "-native"),
            )
        )
    return result[0], result[1]


def admission() -> LocalAdmission:
    return LocalAdmission(
        RUN,
        "2026-09-01T09:58:00Z",
        "2026-09-01T09:59:00Z",
        "c" * 64,
        TENANT,
        ("account-v2", "run-epoch-001"),
        "nexus-hr",
        "lab-clock",
        "producer-incarnation",
        "collector-incarnation",
        "schedule-not-attested",
        tuple((s, "OBSERVED") for s in PRIMARY_TELEMETRY_SOURCES),
    )


def slot(source: str, *, empty: bool = False, target: bool = False) -> ReductionSlot:
    import base64

    _, collector = inputs()
    events = []
    if not empty:
        for f in collector.frames:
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
    start = T0 + timedelta(seconds=60 if empty else 0)
    return ReductionSlot(
        source,
        tuple(events),
        start,
        start + timedelta(seconds=60),
        T0 + timedelta(seconds=240 if target else 120),
        "c" * 64,
        None if source == "SYSTEM_RESOURCE" else TENANT,
        ViewType.SERVICE if source == "SYSTEM_RESOURCE" else ViewType.TENANT,
        admission().account_epoch,
        "OBSERVED",
        "nexus-hr" if source == "SYSTEM_RESOURCE" else None,
    )


def project(
    s: ReductionSlot,
    mode: str = "normal",
    p: NativeEmission | None = None,
    c: NativeEmission | None = None,
):
    before_p, before_c = inputs(mode)
    policy = admission()
    return project_local_coverage(
        p or before_p,
        c or before_c,
        admission=policy,
        admission_sha256=policy.sha256(),
        slots=(s,),
        schema_dir=SCHEMAS,
        decision_time=T0
        + timedelta(seconds=60 if s.cutoff == T0 + timedelta(seconds=240) else 120),
    )


@pytest.mark.parametrize("source", PRIMARY_TELEMETRY_SOURCES)
def test_real_java_activity_to_existing_coverage_callback(source: str) -> None:
    s = slot(source)
    decision = project(s)(s)
    assert decision.state == (A.UNKNOWN if source == "SYSTEM_RESOURCE" else A.OBSERVED)
    assert not decision.sampler_support_complete


@pytest.mark.parametrize("source", PRIMARY_TELEMETRY_SOURCES)
def test_actual_empty_poll_and_producer_interval_no_events(source: str) -> None:
    s = slot(source, empty=True, target=True)
    assert project(s)(s).state == (A.UNKNOWN if source == "SYSTEM_RESOURCE" else A.OBSERVED_EMPTY)


@pytest.mark.parametrize("source", PRIMARY_TELEMETRY_SOURCES)
def test_last_context_checkpoint_after_D_is_unknown(source: str) -> None:
    s = slot(source, empty=True)
    provider = project(s)
    assert provider is None
    position = PRIMARY_TELEMETRY_SOURCES.index(source) * 4
    assert reduce_feature(position, s, coverage=provider).state == A.UNKNOWN


@pytest.mark.parametrize(
    ("mode", "state"), (("failed", A.FAILED_COLLECTION), ("interrupted", A.UNKNOWN))
)
def test_real_java_native_failure_or_interruption_not_empty(mode: str, state: A) -> None:
    s = slot("AUTH")
    assert project(s, mode)(s).state == state


def test_mutation_after_native_reader_rejected() -> None:
    p, c = deepcopy(inputs())
    p.frames[0]["known_at"] = "2026-09-01T09:00:00Z"
    with pytest.raises(AssemblyError, match="LOCAL_NATIVE_SNAPSHOT_CHANGED"):
        project(slot("AUTH"), p=p, c=c)


@pytest.mark.parametrize(
    "change",
    (
        "missing",
        "tamper",
        "duplicate",
        "boot",
        "validator",
        "seal_time",
        "native_missing",
        "native_tamper",
    ),
)
def test_native_copy_damage_refused(tmp_path: Path, change: str) -> None:
    import b1_producer

    original = WORK / "synthetic-normal-v6/producer-facts"
    fresh = tmp_path / "synthetic-copy"
    fresh.mkdir()
    for path in original.iterdir():
        (fresh / path.name).write_bytes(path.read_bytes())
    master = tmp_path / "synthetic-native"
    master.mkdir()
    for path in (original.parent / "producer-native").iterdir():
        (master / path.name).write_bytes(path.read_bytes())
    pins = {p.name: digest(p.read_bytes()) for p in fresh.iterdir()}
    expected = binding("PRODUCER")
    if change == "missing":
        (fresh / "000001.json").unlink()
    elif change == "tamper":
        with (fresh / "000001.json").open("ab") as f:
            f.write(b" ")
    elif change == "duplicate":
        (fresh / "000000.json").write_bytes((fresh / "000001.json").read_bytes())
        pins["000000.json"] = digest((fresh / "000000.json").read_bytes())
    elif change == "boot":
        expected["boot"] = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    elif change == "seal_time":
        seal = object_json((fresh / "seal.json").read_bytes())
        seal["sealed_at"] = "2026-09-01T09:00:00Z"
        (fresh / "seal.json").write_bytes(canonical_bytes(seal))
        pins["seal.json"] = digest((fresh / "seal.json").read_bytes())
    elif change == "native_missing":
        (master / "000001.json").unlink()
    elif change == "native_tamper":
        with (master / "000001.json").open("ab") as f:
            f.write(b" ")
    validator = Draft202012Validator(
        b1_producer.interval_schema()["properties"]["journal"]["items"]
    ).is_valid
    if change == "validator":
        validator = lambda _: False
    with pytest.raises(AssemblyError):
        read_emission(fresh, pins, expected, validator, native_root=master)


@pytest.mark.parametrize("mode", ("duplicate-owner", "quarantine"))
def test_actual_competing_owner_or_quarantine_cannot_become_observed(mode: str) -> None:
    s = slot("AUTH")
    assert project(s, mode)(s).state == A.UNKNOWN
    other = slot("HTTP_REQUEST")
    assert project(other, mode)(other).state == A.OBSERVED


def test_actual_five_consumer_topology_not_one_global_poll() -> None:
    _, collector = inputs()
    consumers = {f["data"]["consumer_id"] for f in collector.frames if f["kind"] == "POLL"}
    assert len(consumers) == 5
    assert any(len(f["data"]["positions"]) == 2 for f in collector.frames if f["kind"] == "POLL")


def test_actual_failed_resource_canonical_original_stays_failed_not_observed() -> None:
    import base64

    _, c = inputs("resource-failed")
    d = next(
        object_json(base64.b64decode(f["data"]["canonical_base64"]))
        for f in c.frames
        if f["kind"] == "STORED"
        and object_json(base64.b64decode(f["data"]["canonical_base64"]))["telemetry_source"]
        == "SYSTEM_RESOURCE"
    )
    e = CanonicalTelemetryEvent(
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
    s = replace(slot("SYSTEM_RESOURCE"), events=(e,))
    provider = project(s, "resource-failed")
    assert provider(s).state == A.FAILED_COLLECTION
    assert reduce_feature(20, s, coverage=provider).value is None
    assert not provider(s).sampler_support_complete


@pytest.mark.parametrize("field", ("scope", "account_epoch", "cutoff"))
def test_wrong_slot_binding_is_refused_even_without_available_fact(field: str) -> None:
    s = slot("AUTH", empty=True)
    value = {
        "scope": "d" * 64,
        "account_epoch": ("wrong", "epoch"),
        "cutoff": s.cutoff + timedelta(microseconds=1),
    }[field]
    with pytest.raises(AssemblyError):
        project(replace(s, **{field: value}))


def test_seal_time_not_backdated_and_no_service_to_tenant_broadcast() -> None:
    p, c = inputs()
    assert parse_utc(p.sealed_at) > T0 + timedelta(seconds=240)
    assert parse_utc(c.sealed_at) > T0 + timedelta(seconds=240)
    s = slot("SYSTEM_RESOURCE")
    provider = project(s)
    with pytest.raises(AssemblyError):
        provider(replace(s, view=ViewType.TENANT, tenant=TENANT))


def test_input_pins_and_existing_reader_revision_unchanged() -> None:
    path = REPO / "tools/research-v2/dataset-v2/src/sentinel_dataset_v2/local_asof_coverage.py"
    assert (
        digest(path.read_bytes())
        == "7c632f4fc4f6e58fcf1606f8165eb4b3ac8c9dbc16a89d905f2c546b22b57ddc"
    )
