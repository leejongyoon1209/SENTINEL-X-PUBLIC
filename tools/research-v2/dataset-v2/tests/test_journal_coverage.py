"""Reuse existing fixtures/validators; no new journal semantics or live access."""

from __future__ import annotations

import importlib
from copy import deepcopy
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

import pytest
from test_assembly import APPLICABILITY, SCHEMAS, D, seal, split, write_json

from sentinel_dataset_v2.assembly import assemble_draft, write_draft
from sentinel_dataset_v2.canonical import canonical_sha256, parse_utc
from sentinel_dataset_v2.constants import Availability, ViewType
from sentinel_dataset_v2.feature_reducers import reduce_feature
from sentinel_dataset_v2.journal_coverage import ExistingJournalCoverage
from sentinel_dataset_v2.reduction import ReductionSlot
from sentinel_dataset_v2.sealed import AssemblyError, IntakeBindings, digest, read_sealed
from sentinel_dataset_v2.telemetry import CanonicalTelemetryEvent

PREFLIGHT = Path(__file__).resolve().parents[2] / "f1-runtime-preflight"


@pytest.fixture(autouse=True)
def current_preflight_source(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(PREFLIGHT))


def fixtures() -> dict[str, Any]:
    producer, pa = importlib.import_module("p1_synthetic").fixture()
    collector, ca = importlib.import_module("p2_synthetic").fixture()
    return {
        "producer.json": producer,
        "producer-anchor.json": pa,
        "collector.json": collector,
        "broker-anchor.json": ca,
    }


def bindings(data: dict[str, Any]) -> IntakeBindings:
    scope = data["producer-anchor.json"]["scope"]
    return IntakeBindings(
        scope["run_id"],
        scope["tenant_id"],
        scope["schema_bundle_sha256"],
        "e" * 64,
        "f" * 64,
        {k.lower(): v for k, v in scope["epochs"].items()},
    )


def inputs(root: Path, data: dict[str, Any]) -> dict[str, str]:
    root.mkdir()
    for name, value in data.items():
        write_json(root / name, value)
    return {p.name: digest(p.read_bytes()) for p in root.iterdir()}


def test_original_filenames_reused_without_rewriting_evidence(tmp_path: Path) -> None:
    data = fixtures()
    roles = {name: "retained-" + name for name in data}
    root = tmp_path / "originals"
    pins = inputs(root, {roles[name]: value for name, value in data.items()})
    provider = ExistingJournalCoverage(root, pins, bindings(data), roles=roles)
    assert provider.report["slot_coverage"] == "UNKNOWN"
    assert {p.name: digest(p.read_bytes()) for p in root.iterdir()} == pins
    assert set(provider.report["input_roles"].values()) == set(pins)


def test_six_source_observations_asof_without_service_broadcast(tmp_path: Path) -> None:
    from datetime import timedelta
    p, pa, cut = importlib.import_module("b1_synthetic").interval_fixture()
    data = fixtures()
    data.update({"producer.json": p, "producer-anchor.json": pa, "producer-cut.json": cut})
    root = tmp_path / "inputs"
    bound = bindings(data)
    provider = ExistingJournalCoverage(root, inputs(root, data), bound)
    s = slot(data, bound)
    assert len(provider.observations_asof(s)) == 1
    assert provider.observations_asof(replace(s, cutoff=s.start - timedelta(microseconds=1))) == ()
    tenant_resource = replace(s, source="SYSTEM_RESOURCE")
    assert provider.observations_asof(tenant_resource) == ()
    service = replace(tenant_resource, view=ViewType.SERVICE)
    observations = provider.observations_asof(service)
    assert len(observations) == 1 and observations[0]["tenant_id"] is None
    assert observations[0]["ingest_time"] is None
    assert provider(service).state == Availability.UNKNOWN
    assert not provider(service).sampler_support_complete


def slot(data: dict[str, Any], bound: IntakeBindings, *, empty: bool = False) -> ReductionSlot:
    scope = data["broker-anchor.json"]["scope"]
    r = data["collector.json"]["canonical"][0]
    e = CanonicalTelemetryEvent(
        bound.collection_run_id,
        r["telemetry_source"],
        r["event_id"],
        parse_utc(r["event_time"]),
        parse_utc(r["ingest_time"]),
        "OBSERVED",
        {"tenant_id": bound.tenant_scope},
        {},
        r["source_payload_sha256"],
    )
    epoch = bound.pseudonym_epochs["account"]
    return ReductionSlot(
        "AUTH",
        () if empty else (e,),
        parse_utc(scope["start"]),
        parse_utc(scope["end_exclusive"]),
        parse_utc(scope["end_exclusive"]),
        canonical_sha256(asdict(bound)),
        bound.tenant_scope,
        ViewType.TENANT,
        (epoch["key_version"], epoch["key_epoch"]),
        "OBSERVED",
    )


def test_directly_reuses_p1_p2_without_promoting_offset_or_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = fixtures()
    counts = {"p1_producer": 0, "p2_collector": 0}
    for name in counts:
        module = importlib.import_module(name)
        original = module.reconcile

        def counted(e: Any, a: Any, fn: Any = original, key: str = name) -> Any:
            counts[key] += 1
            return fn(e, a)

        monkeypatch.setattr(module, "reconcile", counted)
    root = tmp_path / "evidence"
    bound = bindings(data)
    provider = ExistingJournalCoverage(root, inputs(root, data), bound)
    assert counts == {"p1_producer": 1, "p2_collector": 1}
    assert provider.report["producer"]["producer_local_reconciliation"] == "LOCAL_RECONCILED"
    assert provider.report["collector"]["collector_local_reconciliation"] == "LOCAL_RECONCILED"
    for empty in (True, False):
        s = slot(data, bound, empty=empty)
        assert provider(s).state == Availability.UNKNOWN
        assert reduce_feature(0, s, coverage=provider).value is None
        assert not provider(s).sampler_support_complete
    assert "WALL_CLOCK_INTERVAL_WITNESS_NOT_AVAILABLE" in provider.diagnostics(slot(data, bound))
    assert all(
        Path(v["path"]).parent == PREFLIGHT for v in provider.report["validator_sources"].values()
    )


def test_b1_b2_mappers_are_called_not_reimplemented(tmp_path: Path) -> None:
    p, pa, cut = importlib.import_module("b1_synthetic").fixture()
    c, ca, snapshots = importlib.import_module("b2_synthetic").fixture()
    data = {
        "producer.json": p,
        "producer-anchor.json": pa,
        "producer-cut.json": cut,
        "collector.json": c,
        "broker-anchor.json": ca,
        "collector-snapshots.json": snapshots,
    }
    root = tmp_path / "evidence"
    provider = ExistingJournalCoverage(root, inputs(root, data), bindings(data))
    assert provider.report["b1"]["status"] == "LOCAL_MAPPING_RECOMPUTED"
    assert provider.report["b2"]["local_mapping"] == "LOCAL_RECOMPUTED"
    assert provider.report["wire_link"] is not None
    assert provider.report["slot_coverage"] == "UNKNOWN"


@pytest.mark.parametrize("case", ["pin", "truncated", "run", "epoch", "offset-gap"])
def test_existing_negative_boundaries_reject(tmp_path: Path, case: str) -> None:
    data = fixtures()
    bound = bindings(data)
    if case == "run":
        bound = replace(bound, collection_run_id="90000000-0000-4000-8000-000000000001")
    elif case == "epoch":
        bound = replace(
            bound,
            pseudonym_epochs={
                k: {**v, "key_epoch": "other"} for k, v in bound.pseudonym_epochs.items()
            },
        )
    elif case == "offset-gap":
        data["collector.json"]["dispositions"] = []
    root = tmp_path / "evidence"
    pins = inputs(root, data)
    if case == "pin":
        pins["producer.json"] = "a" * 64
    if case == "truncated":
        (root / "producer.json").write_bytes(b"{")
    with pytest.raises((ValueError, AssemblyError)):
        ExistingJournalCoverage(root, pins, bound)


def test_missing_anchor_and_self_reported_missingness_stay_unknown(tmp_path: Path) -> None:
    data = fixtures()
    bound = bindings(data)
    data.pop("broker-anchor.json")
    root = tmp_path / "evidence"
    provider = ExistingJournalCoverage(root, inputs(root, data), bound)
    assert "BROKER_ANCHOR_MISSING" in provider.report["collector"]["diagnostics"]
    assert provider.report["slot_coverage"] == "UNKNOWN"


def test_different_cutoff_scope_cannot_reuse_result(tmp_path: Path) -> None:
    data = fixtures()
    root = tmp_path / "evidence"
    bound = bindings(data)
    provider = ExistingJournalCoverage(root, inputs(root, data), bound)
    s = slot(data, bound)
    first = provider(s)
    from datetime import timedelta

    later = provider(replace(s, cutoff=s.cutoff + timedelta(seconds=180)))
    assert first.binding != later.binding and later.state == Availability.UNKNOWN
    with pytest.raises(AssemblyError, match="JOURNAL_SLOT_SCOPE_BINDING"):
        provider(replace(s, scope="a" * 64))


def test_existing_c3_full_and_empty_diagnostics_are_not_wallclock_proof(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import timedelta

    monkeypatch.syspath_prepend(str(PREFLIGHT.parent / "normal-telemetry-pilot/src"))
    analysis = importlib.import_module("sentinel_normal_pilot.analysis")
    data = fixtures()
    bound = bindings(data)
    root = tmp_path / "inputs"
    provider = ExistingJournalCoverage(root, inputs(root, data), bound)
    s = slot(data, bound, empty=True)
    records = [
        {
            "availability": "OBSERVED",
            "source_payload": {
                "sample_start": (s.start + timedelta(seconds=i)).isoformat(),
                "sample_end": (s.start + timedelta(seconds=i + 10)).isoformat(),
            },
        }
        for i in range(0, 60, 10)
    ]
    full = analysis._bucket_diagnostics(records, s.start, s.end, 10)
    empty = analysis._bucket_diagnostics([], s.start, s.end, 10)
    assert full["fully_covered_buckets"] == 1 and empty["empty_buckets"] == 1
    assert provider(s).state == Availability.UNKNOWN
    assert reduce_feature(0, s, coverage=provider).value is None


def test_reused_findings_are_persisted_by_actual_dataset_assembler(tmp_path: Path) -> None:
    root = tmp_path / "native"
    intake = read_sealed(root, SCHEMAS, seal(root))
    data = fixtures()
    original_scope = data["producer-anchor.json"]["scope"]
    new_scope = {
        **original_scope,
        "run_id": intake.bindings.collection_run_id,
        "tenant_id": intake.bindings.tenant_scope,
        "schema_bundle_sha256": intake.bindings.schema_bundle_sha256,
        "epochs": {k.upper(): v for k, v in intake.bindings.pseudonym_epochs.items()},
    }
    old_digest = importlib.import_module("p1_producer").digest

    def update(value: Any) -> Any:
        if isinstance(value, list):
            return [update(v) for v in value]
        if not isinstance(value, dict):
            return value
        result = {k: update(v) for k, v in value.items()}
        if "scope" in result:
            result["scope"] = deepcopy(new_scope)
        if "scope_sha256" in result:
            result["scope_sha256"] = old_digest(new_scope)
        for name in ("run_id", "collection_run_id", "header_run_id"):
            if name in result:
                result[name] = intake.bindings.collection_run_id
        if "tenant_id" in result:
            result["tenant_id"] = intake.bindings.tenant_scope
        if "epochs" in result:
            result["epochs"] = deepcopy(new_scope["epochs"])
        if "source_epochs" in result:
            result["source_epochs"] = {
                k: deepcopy(new_scope["epochs"][k]) if v else None
                for k, v in result["source_epochs"].items()
            }
        return result

    data = update(data)
    data["producer.json"]["anchor_sha256"] = old_digest(data["producer-anchor.json"])
    data["collector.json"]["anchor_sha256"] = old_digest(data["broker-anchor.json"])
    journal_root = tmp_path / "projections"
    provider = ExistingJournalCoverage(journal_root, inputs(journal_root, data), intake.bindings)
    plan = provider.feature_plan()
    result = assemble_draft(
        intake,
        D,
        plan,
        split(),
        environment="SYNTHETIC",
        capture_contract_version="SYNTHETIC",
        applicability=APPLICABILITY,
    )
    assert all(v is None for row in result.model_input["values"] for v in row)
    assert result.audit["existing_coverage_reconciliation"]["producer"] is not None
    output = tmp_path / "draft"
    write_draft(output, result, intake, plan, source_revision="a" * 64)
    assert (output / "audit/assembly.json").is_file()
    assert result.opportunity["eligibility"] == "INELIGIBLE"
