"""Fresh synthetic trusted-lab archives only. No raw Scope C/runtime access."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from typing import Any
from uuid import UUID

import pytest
from test_assembly import RUN, D
from test_feature_reducers import slot as original_slot

from sentinel_dataset_v2.canonical import canonical_bytes, canonical_sha256, format_utc, parse_utc
from sentinel_dataset_v2.constants import PRIMARY_TELEMETRY_SOURCES, ViewType
from sentinel_dataset_v2.constants import Availability as A
from sentinel_dataset_v2.feature_reducers import reduce_feature
from sentinel_dataset_v2.local_asof_coverage import (
    VERSION,
    ZERO,
    LocalAdmission,
    LocalAsOfCoverage,
    event_document,
    slot_document,
)
from sentinel_dataset_v2.reduction import ReductionSlot
from sentinel_dataset_v2.sealed import AssemblyError, digest


def slot(position: int = 0, *, empty: bool = False, target: bool = False) -> ReductionSlot:
    old = original_slot(position, empty=empty)
    start = D if target else D - timedelta(seconds=60)
    delta = start - old.start
    events = tuple(
        replace(e, event_time=e.event_time + delta, ingest_time=e.ingest_time + delta)
        for e in old.events
    )
    return replace(
        old,
        start=start,
        end=start + timedelta(seconds=60),
        cutoff=D + timedelta(seconds=180) if target else D,
        events=events,
    )


def policy(s: ReductionSlot) -> LocalAdmission:
    tenant = original_slot(0).tenant
    assert tenant
    return LocalAdmission(
        RUN,
        format_utc(D - timedelta(hours=3)),
        format_utc(D - timedelta(hours=2)),
        s.scope,
        tenant,
        s.account_epoch,
        "nexus-hr",
        "lab-clock-incarnation",
        "producer-incarnation",
        "collector-incarnation",
        "sampler-schedule",
        tuple(
            (k, s.applicability if k == s.source else "OBSERVED") for k in PRIMARY_TELEMETRY_SOURCES
        ),
    )


def record(
    s: ReductionSlot, p: LocalAdmission, kind: str, data: dict[str, Any], known: Any = None
) -> dict[str, Any]:
    at = s.end if known is None else known
    return {
        "sequence": 0,
        "previous": ZERO,
        "writer": p.collector if kind in {"EVENT", "COLLECTOR"} else p.producer,
        "clock": p.clock,
        "captured_at": format_utc(at),
        "known_at": format_utc(at),
        "slot": slot_document(s),
        "kind": kind,
        "data": data,
    }


def records(s: ReductionSlot, p: LocalAdmission) -> list[dict[str, Any]]:
    out = [record(s, p, "EVENT", event_document(e), e.ingest_time) for e in s.events]
    inventory = [canonical_sha256(event_document(e)) for e in s.events]
    state = "ACTIVE" if s.applicability == "OBSERVED" else s.applicability
    for kind in ("PRODUCER", "COLLECTOR"):
        data = {
            "state": state,
            "through": format_utc(s.end),
            "inventory": inventory[:],
            "pending": 0,
            "gaps": [],
            "native_ref": "a" * 64,
            "attempts": [
                {
                    "sequence": n + 1,
                    "at": format_utc(e.event_time),
                    "outcome": "SUCCEEDED",
                    "event_hash": h,
                }
                for n, (e, h) in enumerate(zip(s.events, inventory, strict=True))
            ],
        }
        out.append(record(s, p, kind, data))
    return out


def archive(
    rs: list[dict[str, Any]], p: LocalAdmission, *, seal_at: Any = None
) -> tuple[bytes, bytes]:
    rs = [deepcopy(r) for r in rs]
    previous = ZERO
    for i, r in enumerate(rs, 1):
        r["sequence"], r["previous"] = i, previous
        previous = canonical_sha256(r)
    raw = canonical_bytes({"version": VERSION, "admission": p.sha256(), "records": rs})
    last = max(parse_utc(r["known_at"]) for r in rs)
    seal_raw = canonical_bytes(
        {
            "version": VERSION,
            "admission": p.sha256(),
            "journal_sha256": digest(raw),
            "count": len(rs),
            "head": previous,
            "sealed_at": format_utc(last + timedelta(seconds=5) if seal_at is None else seal_at),
        }
    )
    return raw, seal_raw


def load(
    s: ReductionSlot,
    rs: list[dict[str, Any]] | None = None,
    p: LocalAdmission | None = None,
    **kwargs: Any,
) -> LocalAsOfCoverage:
    p = policy(s) if p is None else p
    raw, seal_raw = archive(records(s, p) if rs is None else rs, p, **kwargs)
    return LocalAsOfCoverage(
        raw,
        seal_raw,
        admission=p,
        admission_sha256=p.sha256(),
        journal_sha256=digest(raw),
        seal_sha256=digest(seal_raw),
        decision_time=D,
    )


@pytest.mark.parametrize("position", (0, 4, 8, 12, 16))
def test_original_facts_at_D_late_normal_seal_actual_reducer(position: int) -> None:
    s = slot(position)
    provider = load(s)  # interval facts end at D; final seal at D+5.
    assert provider(s).state == A.OBSERVED
    v = reduce_feature(position, s, coverage=provider)
    assert v.state == A.OBSERVED and v.value == 1


def test_future_first_known_facts_cannot_fill_past_context() -> None:
    s, p = slot(), policy(slot())
    rs = records(s, p)
    for r in rs:
        r["captured_at"] = r["known_at"] = format_utc(D + timedelta(microseconds=1))
    assert load(s, rs)(s).state == A.UNKNOWN


def test_late_failure_does_not_rewrite_past_state() -> None:
    s, p = slot(), policy(slot())
    rs = records(s, p)
    failure = deepcopy(rs[-2])
    failure["known_at"] = failure["captured_at"] = format_utc(D + timedelta(seconds=1))
    failure["data"]["state"] = "FAILED"
    failure["data"]["attempts"].append(
        {
            "sequence": 2,
            "at": format_utc(D + timedelta(seconds=1)),
            "outcome": "FAILED",
            "event_hash": None,
        }
    )
    assert load(s, [*rs, failure])(s).state == A.OBSERVED
    assert load(s, [rs[0], failure])(s).state == A.UNKNOWN


@pytest.mark.parametrize("position", (0, 12, 16))
def test_late_completion_cannot_improve_interrupted_original(position: int) -> None:
    s = slot(position)
    p = policy(s)
    rs = records(s, p)
    later = deepcopy(rs[-2:])
    rs[-2]["data"]["state"] = "INTERRUPTED"
    for r in later:
        r["known_at"] = r["captured_at"] = format_utc(D + timedelta(microseconds=1))
    result = load(s, [*rs, *later]).explain(s)
    assert result.coverage.state == A.UNKNOWN and result.reason == "SOURCE_INTERRUPTED"


@pytest.mark.parametrize("position", (12, 16))
def test_application_database_failure_requires_actual_original_attempt(position: int) -> None:
    s = slot(position, empty=True)
    p = policy(s)
    rs = records(s, p)
    rs[0]["data"]["state"] = "FAILED"
    rs[0]["data"]["attempts"] = [
        {"sequence": 1, "at": format_utc(s.start), "outcome": "FAILED", "event_hash": None}
    ]
    assert load(s, rs)(s).state == A.FAILED_COLLECTION
    rs[0]["data"]["attempts"] = []
    with pytest.raises(AssemblyError, match="LOCAL_ASOF_FAILURE_ACCOUNTING"):
        load(s, rs)


def test_empty_observed_vs_no_evidence() -> None:
    s = slot(empty=True)
    assert load(s)(s).state == A.OBSERVED_EMPTY
    p = policy(s)
    assert load(s, records(s, p)[:1])(s).state == A.UNKNOWN


@pytest.mark.parametrize(
    ("change", "state", "reason"),
    [
        ("failure", A.FAILED_COLLECTION, "ORIGINAL_ATTEMPT_FAILED"),
        ("interrupted", A.UNKNOWN, "SOURCE_INTERRUPTED"),
        ("gap", A.UNKNOWN, "OBSERVATION_GAP"),
        ("pending", A.UNKNOWN, "PENDING_COLLECTION"),
        ("short", A.UNKNOWN, "INTERVAL_NOT_COMPLETE"),
        ("mismatch", A.UNKNOWN, "PRODUCER_COLLECTOR_ACCOUNTING_MISMATCH"),
    ],
)
def test_original_interval_states(change: str, state: A, reason: str) -> None:
    s = slot(empty=True)
    p = policy(s)
    rs = records(s, p)
    d = rs[0]["data"]
    if change == "failure":
        d["state"] = "FAILED"
        d["attempts"] = [
            {"sequence": 1, "at": format_utc(s.start), "outcome": "FAILED", "event_hash": None}
        ]
    elif change == "interrupted":
        d["state"] = "INTERRUPTED"
    elif change == "gap":
        d["gaps"] = [[format_utc(s.start), format_utc(s.start + timedelta(seconds=1))]]
    elif change == "pending":
        d["pending"] = 1
    elif change == "short":
        d["through"] = format_utc(s.end - timedelta(seconds=1))
    else:
        d["inventory"] = ["b" * 64]
        d["attempts"] = [
            {
                "sequence": 1,
                "at": format_utc(s.start),
                "outcome": "SUCCEEDED",
                "event_hash": "b" * 64,
            }
        ]
    result = load(s, rs).explain(s)
    assert result.coverage.state == state and result.reason == reason


@pytest.mark.parametrize("state", ("NOT_INSTRUMENTED", "NOT_APPLICABLE"))
def test_explicit_admitted_unavailable_capabilities(state: str) -> None:
    s = replace(slot(empty=True), applicability=state)
    assert load(s)(s).state == A(state)


@pytest.mark.parametrize(
    ("target", "offset", "accepted"),
    [
        (False, 0, True),
        (False, 1, False),
        (True, 0, True),
        (True, 1, False),
    ],
)
def test_ingest_cutoff_microsecond_boundary(target: bool, offset: int, accepted: bool) -> None:
    s = slot(target=target)
    e = replace(s.events[0], ingest_time=s.cutoff + timedelta(microseconds=offset))
    s = replace(s, events=(e,))
    p = policy(s)
    rs = records(s, p)
    for r in rs[1:]:
        r["captured_at"] = r["known_at"] = format_utc(e.ingest_time)
    provider = load(s, rs)
    if accepted:
        assert provider(s).state == A.OBSERVED
    else:
        with pytest.raises(AssemblyError, match="LOCAL_ASOF_ASOF_EVENT"):
            provider(s)


@pytest.mark.parametrize("target", (False, True))
def test_event_at_interval_end_excluded(target: bool) -> None:
    s = slot(target=target)
    e = replace(s.events[0], event_time=s.end, ingest_time=s.end)
    with pytest.raises(AssemblyError, match="LOCAL_ASOF_ASOF_EVENT"):
        load(s)(replace(s, events=(e,)))


@pytest.mark.parametrize(
    ("offset_us", "accepted"), ((0, True), (-1, False), (59999999, True), (60000000, False))
)
def test_exact_target_event_interval(offset_us: int, accepted: bool) -> None:
    s = slot(target=True)
    time = D + timedelta(microseconds=offset_us)
    s = replace(s, events=(replace(s.events[0], event_time=time, ingest_time=time),))
    p = policy(s)
    if accepted:
        assert load(s, records(s, p))(s).state == A.OBSERVED
    else:
        with pytest.raises(AssemblyError, match="LOCAL_ASOF_EVENT_CLOCK"):
            load(s, records(s, p))


@pytest.mark.parametrize(
    "field", ("source", "scope", "epoch", "tenant", "view", "entity", "applicability")
)
def test_wrong_slot_binding(field: str) -> None:
    s = slot()
    p = policy(s)
    rs = records(s, p)
    rs[0]["slot"][field] = ["other", "epoch"] if field == "epoch" else "wrong"
    with pytest.raises(AssemblyError):
        load(s, rs)


@pytest.mark.parametrize("field", ("writer", "clock", "known_at", "captured_at"))
def test_wrong_writer_or_clock(field: str) -> None:
    s = slot()
    p = policy(s)
    rs = records(s, p)
    rs[0][field] = format_utc(D - timedelta(hours=4)) if field.endswith("at") else "wrong"
    with pytest.raises(AssemblyError):
        load(s, rs)


@pytest.mark.parametrize(
    "change", ("journal", "seal", "admission", "missing", "sequence", "head", "duplicate_key")
)
def test_integrity_rejection(change: str) -> None:
    import json

    s, p = slot(), policy(slot())
    raw, seal_raw = archive(records(s, p), p)
    pin, seal_pin = digest(raw), digest(seal_raw)
    if change == "journal":
        raw += b" "
    elif change == "seal":
        seal_raw += b" "
    elif change == "admission":
        p = replace(p, run_id="different-run")
    elif change in {"missing", "sequence"}:
        d = json.loads(raw)
        if change == "missing":
            del d["records"][0]
        else:
            d["records"][1]["sequence"] = 1
        raw = canonical_bytes(d)
        pin = digest(raw)
    elif change == "head":
        d = json.loads(seal_raw)
        d["head"] = ZERO
        seal_raw = canonical_bytes(d)
        seal_pin = digest(seal_raw)
    else:
        raw = raw.replace(b'{"admission":', b'{"version":"duplicate","admission":', 1)
        pin = digest(raw)
    with pytest.raises(AssemblyError):
        LocalAsOfCoverage(
            raw,
            seal_raw,
            admission=p,
            admission_sha256=policy(s).sha256(),
            journal_sha256=pin,
            seal_sha256=seal_pin,
            decision_time=D,
        )


def test_exact_duplicate_retains_original_but_conflict_rejected() -> None:
    s, p = slot(), policy(slot())
    rs = records(s, p)
    provider = load(s, [rs[0], rs[0], *rs[1:]])
    assert provider.exact_event_duplicates == 1 and provider(s).state == A.OBSERVED
    conflict = deepcopy(rs[0])
    conflict["data"]["source_payload_sha256"] = "f" * 64
    with pytest.raises(AssemblyError, match="LOCAL_ASOF_EVENT_CONFLICT"):
        load(s, [rs[0], conflict, *rs[1:]])


@pytest.mark.parametrize(
    "change", ("before_run", "early_seal", "future_through", "unsupported_capability", "rowcap")
)
def test_archive_bounds_and_factual_time(change: str) -> None:
    s, p = slot(), policy(slot())
    rs = records(s, p)
    kwargs: dict[str, Any] = {}
    if change == "before_run":
        p = replace(p, authorized_at=format_utc(D))
    elif change == "early_seal":
        kwargs["seal_at"] = D - timedelta(microseconds=1)
    elif change == "future_through":
        rs[-1]["data"]["through"] = format_utc(D + timedelta(microseconds=1))
    elif change == "rowcap":
        rs = [rs[0]] * 4097
    else:
        rs[-1]["data"]["state"] = "NOT_INSTRUMENTED"
    with pytest.raises(AssemblyError):
        load(s, rs, p, **kwargs)


def resource(
    return_delay_us: int = 0,
) -> tuple[ReductionSlot, LocalAdmission, list[dict[str, Any]]]:
    s = slot(20)
    e = s.events[0]
    events = []
    ops = []
    previous_completed = s.start - timedelta(seconds=10)
    previous_sample_end = s.start - timedelta(seconds=10)
    for i in range(6):
        due = previous_completed + timedelta(seconds=10)
        finished = due + timedelta(seconds=1)
        completed = finished + timedelta(microseconds=return_delay_us)
        payload = {
            **e.source_payload,
            "sample_start": format_utc(previous_sample_end),
            "sample_end": format_utc(finished),
        }
        sample = replace(
            e,
            event_id=str(UUID(int=i + 1)),
            event_time=finished,
            ingest_time=finished,
            source_payload=payload,
        )
        events.append(sample)
        ops.append(
            {
                "sequence": i + 1,
                "due_at": format_utc(due),
                "finished_at": format_utc(finished),
                "completed_at": format_utc(completed),
                "known_at": format_utc(completed),
                "outcome": "OBSERVED",
                "event_hash": canonical_sha256(event_document(sample)),
                "native_ref": "b" * 64,
            }
        )
        previous_completed, previous_sample_end = completed, finished
    s = replace(s, events=tuple(events))
    p = policy(s)
    rs = records(s, p)
    rs.append(
        record(
            s,
            p,
            "SAMPLER",
            {
                "schedule": p.sampler_schedule,
                "cadence_seconds": 10,
                "previous_completed_at": format_utc(s.start - timedelta(seconds=10)),
                "next_due": format_utc(previous_completed + timedelta(seconds=10)),
                "opportunities": ops,
                "native_ref": "c" * 64,
            },
        )
    )
    return s, p, rs


def test_sampler_fixed_delay_uses_invocation_completion_not_measurement_end() -> None:
    s, p, rs = resource(return_delay_us=100000)
    assert load(s, rs, p)(s).sampler_support_complete
    second = rs[-1]["data"]["opportunities"][1]
    first = rs[-1]["data"]["opportunities"][0]
    second["due_at"] = format_utc(parse_utc(first["finished_at"]) + timedelta(seconds=10))
    with pytest.raises(AssemblyError, match="LOCAL_ASOF_SAMPLER_OPPORTUNITY"):
        load(s, rs, p)


def test_service_sampler_actual_reducer_and_partial_metric() -> None:
    s, p, rs = resource()
    assert load(s, rs, p)(s).sampler_support_complete
    value = reduce_feature(20, s, coverage=load(s, rs, p))
    assert value.state == A.OBSERVED and value.value == 0.25
    for e in s.events:
        e.source_payload["metric_availability"]["cpu_ratio"] = "NOT_INSTRUMENTED"
    # These are new synthetic originals, with new immutable event hashes.
    rs = records(s, p) + [deepcopy(rs[-1])]
    for op, e in zip(rs[-1]["data"]["opportunities"], s.events, strict=True):
        op["event_hash"] = canonical_sha256(event_document(e))
    assert reduce_feature(20, s, coverage=load(s, rs, p)).state == A.NOT_INSTRUMENTED
    assert reduce_feature(21, s, coverage=load(s, rs, p)).state == A.OBSERVED


@pytest.mark.parametrize(
    "change", ("missing", "tail", "failed", "pending", "cadence", "gap", "duplicate", "future")
)
def test_sampler_support_not_inferred_from_count(change: str) -> None:
    s, p, rs = resource()
    d = rs[-1]["data"]
    if change == "missing":
        rs.pop()
    elif change == "tail":
        d["opportunities"].pop()
        d["next_due"] = format_utc(
            parse_utc(d["opportunities"][-1]["completed_at"]) + timedelta(seconds=10)
        )
    elif change in {"failed", "pending"}:
        d["opportunities"][-1]["outcome"] = change.upper()
        d["opportunities"][-1]["event_hash"] = None
    elif change == "cadence":
        d["cadence_seconds"] = 5
    elif change == "gap":
        d["opportunities"][1]["sequence"] = 3
    elif change == "duplicate":
        d["opportunities"][-1]["event_hash"] = d["opportunities"][0]["event_hash"]
    else:
        rs[-1]["known_at"] = rs[-1]["captured_at"] = format_utc(D + timedelta(microseconds=1))
    if change in {"cadence", "gap", "duplicate"}:
        with pytest.raises(AssemblyError):
            load(s, rs, p)(s)
    else:
        expected = A.FAILED_COLLECTION if change == "failed" else A.UNKNOWN
        assert load(s, rs, p)(s).state == expected


def test_resource_never_broadcasts_to_tenant() -> None:
    s, p, rs = resource()
    provider = load(s, rs, p)
    tenant_slot = replace(s, view=ViewType.TENANT, tenant=p.tenant)
    with pytest.raises(AssemblyError, match="LOCAL_ASOF_RESOURCE_BROADCAST"):
        provider(tenant_slot)
    assert provider(replace(tenant_slot, events=())).state == A.NOT_APPLICABLE


def test_default_reducer_without_local_opt_in_still_unknown() -> None:
    assert reduce_feature(0, slot()).state == A.UNKNOWN


def test_no_scope_C_relabel_or_wrong_cutoff() -> None:
    s, p = slot(), policy(slot())
    provider = load(s)
    with pytest.raises(AssemblyError):
        provider(replace(s, events=(replace(s.events[0], collection_run_id="old-Scope-C"),)))
    with pytest.raises(AssemblyError, match="LOCAL_ASOF_CUTOFF"):
        provider(replace(s, cutoff=D + timedelta(microseconds=1)))
    with pytest.raises(AssemblyError):
        load(s, records(s, p), replace(p, producer="replacement-incarnation"))
