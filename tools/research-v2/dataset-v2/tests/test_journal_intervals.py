"""Synthetic external-custody boundary with the actual journal/reducer paths."""

from __future__ import annotations

import hashlib
import importlib
import json
from dataclasses import asdict, replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from test_journal_coverage import PREFLIGHT, bindings, fixtures, inputs, slot

from sentinel_dataset_v2.canonical import canonical_bytes, format_utc, parse_utc
from sentinel_dataset_v2.constants import Availability, ViewType
from sentinel_dataset_v2.feature_reducers import reduce_feature
from sentinel_dataset_v2.journal_coverage import (
    ExistingJournalCoverage,
    VerifiedIntervalEvidence,
)
from sentinel_dataset_v2.reduction import ReductionSlot
from sentinel_dataset_v2.sealed import AssemblyError


@pytest.fixture(autouse=True)
def preflight_sources(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(PREFLIGHT))


class SyntheticCustodian:
    """Pins are held separately from candidate bytes, solely for these tests.

    This models the external authentication boundary. It supplies synthetic
    interval assertions; real independent observation/issuance is not performed.
    """

    def __init__(self) -> None:
        self.records: list[bytes] = []
        self.independent_pins: set[str] = set()

    def retain(self, witness: VerifiedIntervalEvidence) -> None:
        value = asdict(witness)
        value["known_at"] = format_utc(witness.known_at)
        value["failure_times"] = [format_utc(t) for t in witness.failure_times]
        raw = canonical_bytes(value)
        self.records.append(raw)
        self.independent_pins.add(hashlib.sha256(raw).hexdigest())

    def verify(
        self, requested: ReductionSlot, inventory: str
    ) -> tuple[VerifiedIntervalEvidence, ...]:
        results = []
        for raw in self.records:
            if hashlib.sha256(raw).hexdigest() not in self.independent_pins:
                raise AssemblyError("SYNTHETIC_INDEPENDENT_ANCHOR_TAMPERED")
            value = json.loads(raw)
            value["known_at"] = parse_utc(value["known_at"])
            value["failure_times"] = tuple(parse_utc(t) for t in value["failure_times"])
            value["identities"] = tuple(tuple(item) for item in value["identities"])
            results.append(VerifiedIntervalEvidence(**value))
        return tuple(results)


def provider_and_slot(
    tmp_path: Path, *, empty: bool = False, target: bool = False,
    ingest_delta: timedelta | None = None,
) -> tuple[ExistingJournalCoverage, ReductionSlot, SyntheticCustodian]:
    data = fixtures()
    request = next(
        row for row in data["producer.json"]["events"]
        if row["telemetry_source"] == "HTTP_REQUEST"
    )
    topic = importlib.import_module("p2_collector").TOPICS["HTTP_REQUEST"]
    # Link the independent P1/P2 fixtures on the same HTTP source event and wire hash.
    def align(value: Any) -> None:
        if isinstance(value, dict):
            if "telemetry_source" in value:
                value["telemetry_source"] = "HTTP_REQUEST"
            if "event_id" in value:
                value["event_id"] = request["event_id"]
            if "event_time" in value:
                value["event_time"] = request["event_time"]
            if "topic" in value:
                value["topic"] = topic
            if "received_bytes_sha256" in value:
                value["received_bytes_sha256"] = request["outbox_payload_sha256"]
            for child in value.values():
                align(child)
        elif isinstance(value, list):
            for child in value:
                align(child)

    align(data["collector.json"])
    align(data["broker-anchor.json"])
    # Keep real P1/P2 shape/binding validation, with a long enough synthetic cut.
    for obj in data.values():
        obj["scope"]["snapshot_at"] = "2026-10-15T00:04:00.000000Z"
    pdigest = importlib.import_module("p1_producer").digest
    scope = data["producer-anchor.json"]["scope"]

    def rebind(value: Any) -> None:
        if isinstance(value, dict):
            if "scope_sha256" in value:
                value["scope_sha256"] = pdigest(scope)
            for child in value.values():
                rebind(child)
        elif isinstance(value, list):
            for child in value:
                rebind(child)

    for obj in data.values():
        rebind(obj)
    data["producer.json"]["anchor_sha256"] = pdigest(data["producer-anchor.json"])
    data["collector.json"]["anchor_sha256"] = pdigest(data["broker-anchor.json"])
    start = parse_utc(scope["start"])
    decision = start if target else parse_utc(scope["end_exclusive"])
    cutoff = decision + timedelta(seconds=180) if target else decision
    if ingest_delta is not None:
        ingest = (cutoff + ingest_delta).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        data["collector.json"]["canonical"][0]["ingest_time"] = ingest
        data["collector.json"]["registry"][0]["first_ingest_time"] = ingest
        data["collector.json"]["dispositions"][0]["received_time"] = ingest
    bound = bindings(data)
    original = replace(slot(data, bound), source="HTTP_REQUEST")
    # This fixture has no AUTH event; the independent interval certifies an active sensor.
    chosen = replace(original, source="AUTH", events=()) if empty else original
    chosen = replace(chosen, cutoff=cutoff)
    authority = SyntheticCustodian()
    root = tmp_path / "original-evidence"
    provider = ExistingJournalCoverage(
        root, inputs(root, data), bound,
        decision_time=decision, interval_verifier=authority.verify,
    )
    return provider, chosen, authority


def witness_for(provider: ExistingJournalCoverage, s: ReductionSlot) -> VerifiedIntervalEvidence:
    return VerifiedIntervalEvidence(
        slot_binding=s.binding(), input_inventory_sha256=provider.evidence_sha256,
        anchor_sha256="a" * 64, known_at=s.cutoff, identities=s.identities(),
        source_active=True, producer_complete=True, collector_complete=True,
    )


@pytest.mark.parametrize("empty", [False, True])
def test_verified_normal_and_observed_empty(tmp_path: Path, empty: bool) -> None:
    provider, s, authority = provider_and_slot(tmp_path, empty=empty)
    before = {p.name: p.read_bytes() for p in (tmp_path / "original-evidence").iterdir()}
    authority.retain(witness_for(provider, s))
    expected = Availability.OBSERVED_EMPTY if empty else Availability.OBSERVED
    assert provider(s).state == expected
    # Execute the existing real reducer, not a mocked admission result.
    if empty:
        reduced = reduce_feature(0, s, coverage=provider)
        assert reduced.value == 0 and reduced.state == expected
    else:
        assert reduce_feature(4, s, coverage=provider).value == 1
    assert not provider(s).sampler_support_complete
    assert before == {p.name: p.read_bytes() for p in (tmp_path / "original-evidence").iterdir()}
    assert provider.report["producer"]["authenticity"] == "EXTERNALLY_UNVERIFIED"


def test_missing_and_tampered_independent_anchor(tmp_path: Path) -> None:
    provider, s, authority = provider_and_slot(tmp_path)
    assert provider(s).state == Availability.UNKNOWN
    authority.retain(witness_for(provider, s))
    authority.records[0] = authority.records[0].replace(b'"source_active":true', b'"source_active":false')
    with pytest.raises(AssemblyError, match="SYNTHETIC_INDEPENDENT_ANCHOR_TAMPERED"):
        provider(s)


@pytest.mark.parametrize("case", ["source", "scope", "epoch", "view", "tenant", "run"])
def test_slot_binding_mismatch(tmp_path: Path, case: str) -> None:
    provider, s, authority = provider_and_slot(tmp_path)
    authority.retain(witness_for(provider, s))
    if case == "source":
        changed = replace(s, source="HTTP_RESPONSE")
    elif case == "scope":
        changed = replace(s, scope="f" * 64)
    elif case == "epoch":
        changed = replace(s, account_epoch=("other", "other"))
    elif case == "view":
        changed = replace(s, view=ViewType.SERVICE)
    elif case == "tenant":
        changed = replace(s, tenant="99999999-9999-4999-8999-999999999999")
    else:
        changed = replace(s, events=(replace(s.events[0], collection_run_id="wrong"),))
    with pytest.raises(AssemblyError):
        provider(changed)


@pytest.mark.parametrize("case", ["slot", "inventory", "anchor", "events", "failure-time"])
def test_witness_binding_mismatch(tmp_path: Path, case: str) -> None:
    provider, s, authority = provider_and_slot(tmp_path)
    witness = witness_for(provider, s)
    changes: dict[str, Any] = {
        "slot": {"slot_binding": "f" * 64},
        "inventory": {"input_inventory_sha256": "f" * 64},
        "anchor": {"anchor_sha256": "invalid"},
        "events": {"identities": ()},
        "failure-time": {"failure_times": (s.end,)},
    }[case]
    authority.retain(replace(witness, **changes))
    with pytest.raises(AssemblyError):
        provider(s)


@pytest.mark.parametrize("target", [False, True])
@pytest.mark.parametrize("delta", [timedelta(0), timedelta(microseconds=1)])
def test_exact_context_and_target_ingest_cutoff(
    tmp_path: Path, target: bool, delta: timedelta
) -> None:
    provider, s, authority = provider_and_slot(tmp_path, target=target, ingest_delta=delta)
    authority.retain(witness_for(provider, s))
    if delta == timedelta(0):
        assert provider(s).state == Availability.OBSERVED
    else:
        with pytest.raises(AssemblyError, match="JOURNAL_CAUSAL_EVENT"):
            provider(s)


@pytest.mark.parametrize("target", [False, True])
def test_event_at_half_open_end_rejects(tmp_path: Path, target: bool) -> None:
    provider, s, authority = provider_and_slot(tmp_path, target=target)
    altered = replace(s.events[0], event_time=s.end)
    s = replace(s, events=(altered,))
    authority.retain(witness_for(provider, s))
    with pytest.raises(AssemblyError):
        provider(s)


@pytest.mark.parametrize("case", ["inactive", "producer-gap", "collector-gap", "late-anchor"])
def test_interrupted_delayed_or_incomplete_stays_unknown(tmp_path: Path, case: str) -> None:
    provider, s, authority = provider_and_slot(tmp_path, empty=True)
    changes: dict[str, Any] = {
        "inactive": {"source_active": False},
        "producer-gap": {"producer_complete": False},
        "collector-gap": {"collector_complete": False},
        "late-anchor": {"known_at": s.cutoff + timedelta(microseconds=1)},
    }[case]
    authority.retain(replace(witness_for(provider, s), **changes))
    assert provider(s).state == Availability.UNKNOWN
    assert reduce_feature(0, s, coverage=provider).value is None


def test_known_failure_is_distinct_from_observed_empty(tmp_path: Path) -> None:
    provider, s, authority = provider_and_slot(tmp_path, empty=True)
    authority.retain(replace(
        witness_for(provider, s), producer_complete=False,
        failure_times=(s.start + timedelta(seconds=10),),
    ))
    assert provider(s).state == Availability.FAILED_COLLECTION
    reduced = reduce_feature(0, s, coverage=provider)
    assert reduced.value is None and reduced.state == Availability.FAILED_COLLECTION


def test_future_failure_does_not_change_past_verdict(tmp_path: Path) -> None:
    provider, s, authority = provider_and_slot(tmp_path)
    current = witness_for(provider, s)
    authority.retain(current)
    before = provider(s)
    authority.retain(replace(
        current, known_at=s.cutoff + timedelta(seconds=1), anchor_sha256="b" * 64,
        failure_times=(s.start + timedelta(seconds=10),),
    ))
    assert provider(s) == before


def test_conflicting_asof_anchors_fail_closed(tmp_path: Path) -> None:
    provider, s, authority = provider_and_slot(tmp_path)
    witness = witness_for(provider, s)
    authority.retain(witness)
    authority.retain(replace(witness, source_active=False, anchor_sha256="b" * 64))
    with pytest.raises(AssemblyError, match="JOURNAL_INTERVAL_CONTRADICTION"):
        provider(s)


def test_omitted_canonical_event_cannot_be_declared_empty(tmp_path: Path) -> None:
    provider, s, authority = provider_and_slot(tmp_path)
    s = replace(s, events=())
    authority.retain(witness_for(provider, s))
    with pytest.raises(AssemblyError, match="JOURNAL_ASOF_EVENT_INVENTORY"):
        provider(s)


def test_resource_is_not_promoted_by_tenant_interval_authority(tmp_path: Path) -> None:
    provider, s, authority = provider_and_slot(tmp_path, empty=True)
    s = replace(s, source="SYSTEM_RESOURCE", view=ViewType.SERVICE)
    authority.retain(witness_for(provider, s))
    result = provider(s)
    assert result.state == Availability.UNKNOWN and not result.sampler_support_complete


def test_missing_original_anchor_stays_unknown(tmp_path: Path) -> None:
    data = fixtures()
    data.pop("producer-anchor.json")
    bound = bindings(fixtures())
    s = slot(fixtures(), bound)
    authority = SyntheticCustodian()
    provider = ExistingJournalCoverage(
        tmp_path / "incomplete", inputs(tmp_path / "incomplete", data), bound,
        decision_time=s.end, interval_verifier=authority.verify,
    )
    authority.retain(witness_for(provider, s))
    assert provider(s).state == Availability.UNKNOWN


def test_self_reported_p1_observed_flag_keeps_default_unknown(tmp_path: Path) -> None:
    data = fixtures()
    root = tmp_path / "evidence"
    provider = ExistingJournalCoverage(root, inputs(root, data), bindings(data))
    assert provider(slot(data, bindings(data))).state == Availability.UNKNOWN


def test_verifier_requires_explicit_decision_time(tmp_path: Path) -> None:
    data = fixtures()
    with pytest.raises(AssemblyError, match="JOURNAL_DECISION_TIME_REQUIRED"):
        ExistingJournalCoverage(
            tmp_path / "unused", {}, bindings(data), interval_verifier=SyntheticCustodian().verify
        )


@pytest.mark.parametrize("target", [False, True])
def test_wrong_cutoff_cannot_reinterpret_context_as_target(tmp_path: Path, target: bool) -> None:
    provider, s, authority = provider_and_slot(tmp_path, target=target)
    s = replace(s, cutoff=s.cutoff + timedelta(seconds=60))
    authority.retain(witness_for(provider, s))
    with pytest.raises(AssemblyError, match="JOURNAL_CAUSAL_CUTOFF"):
        provider(s)


def test_original_event_identity_or_payload_mismatch_rejects(tmp_path: Path) -> None:
    provider, s, authority = provider_and_slot(tmp_path)
    event = replace(s.events[0], source_payload_sha256="f" * 64)
    s = replace(s, events=(event,))
    authority.retain(witness_for(provider, s))
    with pytest.raises(AssemblyError, match="JOURNAL_SLOT_OR_EVENT_BINDING"):
        provider(s)


def test_b1_missing_independent_cut_cannot_gain_authority(tmp_path: Path) -> None:
    p, pa, _ = importlib.import_module("b1_synthetic").fixture()
    data = fixtures()
    data.update({"producer.json": p, "producer-anchor.json": pa})
    s = slot(data, bindings(data))
    authority = SyntheticCustodian()
    provider = ExistingJournalCoverage(
        tmp_path / "evidence", inputs(tmp_path / "evidence", data), bindings(data),
        decision_time=s.end, interval_verifier=authority.verify,
    )
    authority.retain(witness_for(provider, s))
    assert provider(s).state == Availability.UNKNOWN


def test_verifier_receives_isolated_slot_copy(tmp_path: Path) -> None:
    provider, s, authority = provider_and_slot(tmp_path)
    authority.retain(witness_for(provider, s))

    def mutating_verifier(
        value: ReductionSlot, inventory: str
    ) -> tuple[VerifiedIntervalEvidence, ...]:
        value.events[0].correlation.clear()
        return authority.verify(value, inventory)

    provider.interval_verifier = mutating_verifier
    assert provider(s).state == Availability.OBSERVED
    assert s.events[0].correlation["tenant_id"] == s.tenant


def test_anchor_cannot_know_future_ingestion(tmp_path: Path) -> None:
    provider, s, authority = provider_and_slot(
        tmp_path, target=True, ingest_delta=timedelta(0)
    )
    authority.retain(replace(witness_for(provider, s), known_at=s.end))
    with pytest.raises(AssemblyError, match="JOURNAL_INTERVAL_BEFORE_EVENT_INGEST"):
        provider(s)
