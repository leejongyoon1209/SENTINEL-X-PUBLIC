"""Synthetic only: no acquisition, production features, truth or authority."""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from sentinel_dataset_v2.__main__ import main
from sentinel_dataset_v2.access import ForecastReceipt, ModelInputReader, RestrictedTargetReader
from sentinel_dataset_v2.assembly import (
    FeaturePlan,
    FeatureReducer,
    assemble_draft,
    write_draft,
)
from sentinel_dataset_v2.canonical import canonical_bytes, canonical_sha256, format_utc
from sentinel_dataset_v2.constants import PRIMARY_TELEMETRY_SOURCES, ViewType
from sentinel_dataset_v2.identity import OpportunityIdentity
from sentinel_dataset_v2.sealed import (
    TOPICS,
    AssemblyError,
    IntakeBindings,
    SealedIntake,
    digest,
    read_sealed,
    telemetry_schema_hash,
)
from sentinel_dataset_v2.splits import build_split_manifest, tenant_partition

REPO = Path(__file__).resolve().parents[4]
SCHEMAS = REPO / "packages/event-schemas/schemas"
EXAMPLES = REPO / "packages/event-schemas/examples/telemetry-v2"
D = datetime(2026, 9, 1, 12, tzinfo=UTC)
RUN = "90000000-0000-4000-8000-000000000001"
# Find a DEVELOPMENT tenant by the actual frozen hash rule, not list balancing.
TENANT = next(
    str(UUID(int=i)) for i in range(1, 100) if tenant_partition(str(UUID(int=i))) == "DEVELOPMENT"
)
APPLICABILITY = dict.fromkeys(PRIMARY_TELEMETRY_SOURCES, "OBSERVED")


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_bytes(value) + b"\n")


def documents() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for source in PRIMARY_TELEMETRY_SOURCES:
        filename = source.lower().replace("_", "-") + ".valid.json"
        original = json.loads((EXAMPLES / filename).read_bytes())
        original["correlation"]["tenant_id"] = TENANT
        original["event_time"] = format_utc(D - timedelta(seconds=3599))
        if source == "SYSTEM_RESOURCE":
            original["payload"]["sample_start"] = format_utc(D - timedelta(seconds=3600))
            original["payload"]["sample_end"] = original["event_time"]
        envelope = {k: v for k, v in original.items() if k != "payload"}
        envelope.update(
            {
                "canonical_schema_name": "sentinel.telemetry.canonical-event",
                "canonical_schema_version": "2.0.0",
                "collection_run_id": RUN,
                "ingest_time": format_utc(D - timedelta(seconds=3598)),
                "source_payload": original["payload"],
                "source_payload_sha256": canonical_sha256(original),
                "provenance": {
                    "topic": TOPICS[source],
                    "partition": 0,
                    "offset": 0,
                    "collector_version": "telemetry-collector-v2.0.0",
                },
            }
        )
        records.append(envelope)
    return records


def reseal(root: Path) -> IntakeBindings:
    """Generate a fresh synthetic native-format fixture, never historical evidence."""
    manifest = json.loads((root / "manifest.json").read_bytes())
    manifest["files"] = [
        {
            "path": p.relative_to(root).as_posix(),
            "bytes": len(p.read_bytes()),
            "sha256": digest(p.read_bytes()),
        }
        for p in sorted(root.rglob("*"))
        if p.is_file() and p.name not in {"manifest.json", "SHA256SUMS.txt"}
    ]
    write_json(root / "manifest.json", manifest)
    lines = [
        f"{digest(p.read_bytes())}  {p.relative_to(root).as_posix()}\n"
        for p in sorted(root.rglob("*"))
        if p.is_file() and p.name != "SHA256SUMS.txt"
    ]
    (root / "SHA256SUMS.txt").write_bytes("".join(lines).encode())
    return IntakeBindings(
        RUN,
        TENANT,
        manifest["schema_bundle_sha256"],
        digest((root / "manifest.json").read_bytes()),
        digest((root / "SHA256SUMS.txt").read_bytes()),
        manifest["pseudonym_epochs"],
    )


def seal(root: Path, records: list[dict[str, Any]] | None = None) -> IntakeBindings:
    records = documents() if records is None else records
    root.mkdir()
    epochs = {
        p: {"key_version": f"{p}-v2", "key_epoch": "run-epoch-001"}
        for p in ("source", "actor", "account", "instance")
    }
    for index, record in enumerate(records):
        path = root / "canonical" / record["telemetry_source"] / f"part-{index:012}.jsonl"
        write_json(path, record)
        path.with_suffix(".sha256").write_bytes(
            f"{digest(path.read_bytes())}  {path.name}\n".encode()
        )
        registry_path = (
            root / "registry" / record["telemetry_source"] / (record["event_id"] + ".json")
        )
        if not registry_path.exists():
            entry = {
                "telemetry_source": record["telemetry_source"],
                "event_id": record["event_id"],
                "source_payload_sha256": record["source_payload_sha256"],
                "relative_path": path.relative_to(root).as_posix(),
                "file_sha256": digest(path.read_bytes()),
                "first_ingest_time": record["ingest_time"],
                "duplicate_count": 0,
                "conflict": False,
            }
            entry["entry_sha256"] = canonical_sha256(entry)
            write_json(registry_path, entry)
    common = {
        "collection_run_id": RUN,
        "schema_bundle_sha256": telemetry_schema_hash(SCHEMAS),
        "collector_revision": "SYNTHETIC",
        "started_at": format_utc(D - timedelta(hours=2)),
        "source_topics": sorted(TOPICS.values()),
        "pseudonym_epochs": epochs,
        "accepted_count": len({(r["telemetry_source"], r["event_id"]) for r in records}),
        "duplicate_count": 0,
        "conflict_count": 0,
        "quarantined_count": 0,
    }
    write_json(
        root / "run.json",
        {**common, "status": "SEALED", "schema_bundle_version": "security-telemetry-schema-v2.0.0"},
    )
    write_json(
        root / "manifest.json",
        {
            **common,
            "run_state": "SEALED",
            "canonical_schema_version": "2.0.0",
            "source_schema_version": "2.0.0",
            "files": [],
        },
    )
    return reseal(root)


def count(payloads: tuple[Mapping[str, Any], ...]) -> int:
    return len(payloads)


def plan() -> FeaturePlan:
    specification = b"SYNTHETIC TEST COUNTERS ONLY; NOT SCIENTIFIC FEATURES"
    return FeaturePlan(
        {
            "feature_schema_version": "feature-spec-v2.0.0",
            "namespace": "SYNTHETIC_ONLY",
            "semantic_version": "0.0.0",
            "lifecycle_state": "DRAFT",
            "test_independent": True,
            "specification_hash": digest(specification),
        },
        specification,
        tuple(FeatureReducer(s, "synthetic_count", count) for s in PRIMARY_TELEMETRY_SOURCES),
    )


def split() -> dict[str, Any]:
    oid = str(
        OpportunityIdentity(
            UUID(TENANT), ViewType.TENANT, None, D - timedelta(hours=1), D
        ).identifier()
    )
    blocks = [
        {
            "block_id": str(i),
            "start": format_utc(D + timedelta(days=i, hours=-2)),
            "end": format_utc(D + timedelta(days=i, hours=1)),
        }
        for i in range(5)
    ]
    return build_split_manifest(
        {TENANT: tenant_partition(TENANT).value},
        blocks,
        [
            {
                "opportunity_id": oid,
                "tenant_scope": TENANT,
                "tenant_partition": "DEVELOPMENT",
                "split": "TRAIN_NORMAL",
                "actor_group_id": "synthetic-actor",
            }
        ],
    )


def assemble(intake: SealedIntake, **kwargs: Any) -> Any:
    options: dict[str, Any] = {
        "environment": "SYNTHETIC",
        "capture_contract_version": "SYNTHETIC",
        "applicability": APPLICABILITY,
    }
    options.update(kwargs)
    return assemble_draft(intake, D, plan(), split(), **options)


@pytest.fixture
def intake(tmp_path: Path) -> SealedIntake:
    root = tmp_path / "sealed"
    return read_sealed(root, SCHEMAS, seal(root))


def test_six_source_draft_output_and_reader_boundary(intake: SealedIntake, tmp_path: Path) -> None:
    result = assemble(intake)
    assert len(result.model_input["values"]) == 60
    assert result.model_input["values"][0] == [1] * 6
    assert result.model_input["values"][1] == [None] * 6
    assert result.model_input["availability_masks"][1] == ["UNKNOWN"] * 6
    assert result.target["target_values"] == [[None] * 6]
    assert result.model_input["time_offsets"] == list(range(-3600, 0, 60))
    output = tmp_path / "output"
    manifest = write_draft(output, result, intake, plan(), source_revision="a" * 64)
    pq = importlib.import_module("pyarrow.parquet")

    path = "model-inputs/behavioral-multivariate-v2.0.0/TENANT/part-00000.parquet"
    assert pq.read_table(ModelInputReader(output).resolve(path)).to_pylist() == [result.model_input]
    with pytest.raises(PermissionError):
        ModelInputReader(output).resolve("evaluation-targets/x")
    assert manifest["lifecycle_state"] == "DRAFT"
    assert not (output / "labels").exists()
    forecast = tmp_path / "forecast"
    forecast.write_bytes(b"fixed forecast")
    receipt = ForecastReceipt(
        result.target["model_input_id"],
        result.target["opportunity_id"],
        result.model_input["forecast_fixed_time"],
        forecast,
        digest(b"fixed forecast"),
    )
    target_path = "evaluation-targets/behavioral-multivariate-v2.0.0/TENANT/part-00000.parquet"
    assert (
        RestrictedTargetReader(output)
        .resolve_after_forecast(
            target_path,
            receipt,
            expected_model_input_id=receipt.model_input_id,
            expected_opportunity_id=receipt.opportunity_id,
            expected_forecast_fixed_time=receipt.forecast_fixed_time,
        )
        .is_file()
    )


@pytest.mark.parametrize(
    ("seconds", "ingest", "slot", "reason"),
    [
        (-3600, 0, 0, None),
        (-3600.000001, 0, None, "OUTSIDE_OPPORTUNITY"),
        (-0.000001, 0, 59, None),
        (0, 180, 60, None),
        (59.999999, 180, 60, None),
        (60, 180, None, "OUTSIDE_OPPORTUNITY"),
        (-1, 0.000001, None, "LATE_OR_DROPPED"),
        (0, 180.000001, None, "LATE_OR_DROPPED"),
    ],
)
def test_exact_time_boundaries(
    intake: SealedIntake, seconds: float, ingest: float, slot: int | None, reason: str | None
) -> None:
    event = replace(
        intake.events[0],
        event_time=D + timedelta(seconds=seconds),
        ingest_time=D + timedelta(seconds=ingest),
    )
    result = assemble(replace(intake, events=(event,)))
    combined = result.model_input["values"] + result.target["target_values"]
    assert sum(row[0] or 0 for row in combined) == (1 if slot is not None else 0)
    if slot is not None:
        assert combined[slot][0] == 1
    if reason:
        assert result.audit["excluded_events"][0]["reason"] == reason


def test_duplicate_and_cross_source_identity(tmp_path: Path) -> None:
    records = documents()
    records[1]["event_id"] = records[0]["event_id"]
    original = {
        k: v
        for k, v in records[1].items()
        if k
        in (
            "source_schema_name",
            "source_schema_version",
            "telemetry_source",
            "event_id",
            "event_time",
            "capture_point",
            "availability",
            "correlation",
            "pseudonym_contexts",
        )
    }
    original["payload"] = records[1]["source_payload"]
    records[1]["source_payload_sha256"] = canonical_sha256(original)
    records.append(deepcopy(records[0]))
    root = tmp_path / "sealed"
    admitted = read_sealed(root, SCHEMAS, seal(root, records))
    assert len(admitted.events) == 6 and admitted.duplicate_arrivals == 1
    assert assemble(admitted).model_input["values"][0] == [1] * 6


@pytest.mark.parametrize(
    ("mutation", "code"),
    [
        (
            lambda d: d.update(collection_run_id="90000000-0000-4000-8000-000000000002"),
            "RUN_BINDING",
        ),
        (
            lambda d: d["correlation"].update(tenant_id="20000000-0000-4000-8000-000000000002"),
            "SOURCE_PAYLOAD_HASH",
        ),
        (lambda d: d.update(source_payload_sha256="a" * 64), "SOURCE_PAYLOAD_HASH"),
    ],
)
def test_sealed_event_binding(
    tmp_path: Path, mutation: Callable[[dict[str, Any]], None], code: str
) -> None:
    records = documents()
    mutation(records[0])
    root = tmp_path / "sealed"
    bindings = seal(root, records)
    with pytest.raises(AssemblyError, match=code):
        read_sealed(root, SCHEMAS, bindings)


def test_tamper_wrong_pin_and_unlisted_file(tmp_path: Path) -> None:
    root = tmp_path / "sealed"
    bindings = seal(root)
    with pytest.raises(AssemblyError, match="CONTENT_HASH_MISMATCH"):
        read_sealed(root, SCHEMAS, replace(bindings, manifest_sha256="a" * 64))
    record = next((root / "canonical").rglob("*.jsonl"))
    raw = record.read_bytes()
    record.write_bytes(raw + b" ")
    with pytest.raises(AssemblyError, match="CONTENT_HASH_MISMATCH"):
        read_sealed(root, SCHEMAS, bindings)
    record.write_bytes(raw)
    (root / "unlisted").write_bytes(b"unsafe")
    with pytest.raises(AssemblyError, match="INCOMPLETE_SEALED_INVENTORY"):
        read_sealed(root, SCHEMAS, bindings)


@pytest.mark.parametrize(
    "state",
    ["NOT_APPLICABLE", "NOT_INSTRUMENTED", "FAILED_COLLECTION", "CENSORED_BY_CONTROL", "UNKNOWN"],
)
def test_explicit_missingness(intake: SealedIntake, state: str) -> None:
    without_db = replace(
        intake, events=tuple(e for e in intake.events if e.telemetry_source != "DATABASE")
    )
    result = assemble(without_db, applicability={**APPLICABILITY, "DATABASE": state})
    assert result.model_input["values"][0][4] is None
    assert result.model_input["availability_masks"][0][4] == state


def test_no_invented_observed_empty_or_applicability(intake: SealedIntake) -> None:
    with pytest.raises(AssemblyError, match="APPLICABILITY_CONTRADICTION"):
        assemble(intake, applicability={**APPLICABILITY, "DATABASE": "NOT_APPLICABLE"})
    with pytest.raises(AssemblyError, match="UNSUPPORTED_COVERAGE_CLAIM"):
        assemble(intake, applicability={**APPLICABILITY, "DATABASE": "OBSERVED_EMPTY"})


def test_incomplete_history_and_final_state(intake: SealedIntake) -> None:
    with pytest.raises(AssemblyError, match="INCOMPLETE_LEADING_CONTEXT"):
        assemble(replace(intake, manifest={**intake.manifest, "started_at": format_utc(D)}))
    with pytest.raises(ValueError, match="FROZEN feature"):
        assemble(intake, lifecycle_state="GENERATED")
    features = plan()
    frozen = replace(features, metadata={**features.metadata, "lifecycle_state": "FROZEN"})
    with pytest.raises(AssemblyError, match="FINAL_FEATURE_FORMULAS"):
        assemble_draft(
            intake,
            D,
            frozen,
            split(),
            environment="S",
            capture_contract_version="S",
            applicability=APPLICABILITY,
            lifecycle_state="GENERATED",
        )


def test_split_overlap_and_contamination(intake: SealedIntake) -> None:
    manifest = split()
    manifest["memberships"].append(
        {**manifest["memberships"][0], "opportunity_id": "other", "split": "TEST_ATTACK"}
    )
    with pytest.raises(ValueError, match="crosses splits"):
        assemble_draft(
            intake,
            D,
            plan(),
            manifest,
            environment="S",
            capture_contract_version="S",
            applicability=APPLICABILITY,
        )


def test_leakage_and_numerical_validation(intake: SealedIntake) -> None:
    def invalid(payloads: tuple[Mapping[str, Any], ...]) -> Any:
        assert all("correlation" not in p and "event_id" not in p for p in payloads)
        return {"truth_class": "ATTACK"}

    features = plan()
    bad = replace(
        features, reducers=(replace(features.reducers[0], reduce=invalid), *features.reducers[1:])
    )
    with pytest.raises(AssemblyError, match="NON_NUMERIC"):
        assemble_draft(
            intake,
            D,
            bad,
            split(),
            environment="S",
            capture_contract_version="S",
            applicability=APPLICABILITY,
        )


def test_deterministic_parquet_and_preserved_inputs(intake: SealedIntake, tmp_path: Path) -> None:
    result = assemble(intake)
    roots = [tmp_path / "out1", tmp_path / "out2"]
    manifests = [write_draft(p, result, intake, plan(), source_revision="a" * 64) for p in roots]
    assert manifests[0] == manifests[1]
    assert {
        p.relative_to(roots[0]): digest(p.read_bytes()) for p in roots[0].rglob("*") if p.is_file()
    } == {
        p.relative_to(roots[1]): digest(p.read_bytes()) for p in roots[1].rglob("*") if p.is_file()
    }
    with pytest.raises(AssemblyError, match="OUTPUT_ROOT_ALREADY_EXISTS"):
        write_draft(roots[0], result, intake, plan(), source_revision="a" * 64)


def test_cli_from_unrelated_directory(tmp_path: Path) -> None:
    root = tmp_path / "sealed"
    bindings = seal(root)
    request = tmp_path / "request.json"
    from dataclasses import asdict

    write_json(
        request,
        {
            "bindings": asdict(bindings),
            "synthetic": True,
            "decision_time": format_utc(D),
            "split_manifest": split(),
            "applicability": APPLICABILITY,
        },
    )
    args = [
        "--sealed-root",
        str(root),
        "--schema-dir",
        str(SCHEMAS),
        "--request",
        str(request),
        "--request-sha256",
        digest(request.read_bytes()),
    ]
    assert main(args) == 0
    assert main([*args, "--output", str(tmp_path / "not-approved")]) == 1
    assert not (tmp_path / "not-approved").exists()
    env = {**os.environ, "PYTHONPATH": str(REPO / "tools/research-v2/dataset-v2/src")}
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "sentinel_dataset_v2",
            *args,
            "--output",
            str(tmp_path / "cli-draft"),
            "--synthetic-diagnostic",
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert json.loads(proc.stdout)["classification"] == "SYNTHETIC_DRAFT_ASSEMBLED"


def update_original_hash(record: dict[str, Any]) -> None:
    original = {
        k: record[k]
        for k in (
            "source_schema_name",
            "source_schema_version",
            "telemetry_source",
            "event_id",
            "event_time",
            "capture_point",
            "availability",
            "correlation",
            "pseudonym_contexts",
        )
    }
    original["payload"] = record["source_payload"]
    record["source_payload_sha256"] = canonical_sha256(original)


@pytest.mark.parametrize(
    ("field", "code"),
    [
        ("tenant", "TENANT_BINDING"),
        ("epoch", "EPOCH_BINDING"),
        ("topic", "SOURCE_TOPIC_BINDING"),
        ("transport", "TRANSPORT_BINDING"),
    ],
)
def test_coherently_rehashed_wrong_bindings(tmp_path: Path, field: str, code: str) -> None:
    records = documents()
    if field == "tenant":
        records[0]["correlation"]["tenant_id"] = "20000000-0000-4000-8000-000000000002"
    elif field == "epoch":
        records[0]["pseudonym_contexts"]["source"]["key_epoch"] = "other-epoch"
    elif field == "topic":
        records[0]["provenance"]["topic"] = TOPICS["DATABASE"]
    else:
        records[0]["provenance"]["offset"] = None
    update_original_hash(records[0])
    root = tmp_path / "sealed"
    with pytest.raises(AssemblyError, match=code):
        read_sealed(root, SCHEMAS, seal(root, records))


def test_conflicting_duplicate_fails_at_identity_boundary(tmp_path: Path) -> None:
    records = documents()
    changed = deepcopy(records[0])
    changed["source_payload"]["role"] = "OTHER_ROLE"
    update_original_hash(changed)
    records.append(changed)
    root = tmp_path / "sealed"
    with pytest.raises(AssemblyError, match="CONFLICTING_DUPLICATE"):
        read_sealed(root, SCHEMAS, seal(root, records))


@pytest.mark.parametrize("change", ["schema", "unsealed", "quarantine", "missing-registry"])
def test_sealing_contract_failures(tmp_path: Path, change: str) -> None:
    root = tmp_path / "sealed"
    bindings = seal(root)
    if change == "schema":
        with pytest.raises(AssemblyError, match="LOCAL_SCHEMA_BUNDLE_MISMATCH"):
            read_sealed(root, SCHEMAS, replace(bindings, schema_bundle_sha256="a" * 64))
        return
    if change == "missing-registry":
        registry = next((root / "registry").rglob("*.json"))
        registry.unlink()  # synthetic fixture only
        code = "MISSING_REGISTRY_EVIDENCE"
    else:
        manifest = json.loads((root / "manifest.json").read_bytes())
        run = json.loads((root / "run.json").read_bytes())
        if change == "unsealed":
            manifest["run_state"] = run["status"] = "COLLECTING"
            code = "INPUT_NOT_SEALED"
        else:
            manifest["quarantined_count"] = run["quarantined_count"] = 1
            code = "INPUT_CONFLICT_OR_QUARANTINE"
        write_json(root / "run.json", run)
        write_json(root / "manifest.json", manifest)
    bindings = reseal(root)
    with pytest.raises(AssemblyError, match=code):
        read_sealed(root, SCHEMAS, bindings)


def test_unsafe_checksum_path_and_missing_seal(tmp_path: Path) -> None:
    root = tmp_path / "sealed"
    bindings = seal(root)
    (root / "SHA256SUMS.txt").write_bytes(b"a" * 64 + b"  ../outside\n")
    bindings = replace(bindings, checksum_set_sha256=digest((root / "SHA256SUMS.txt").read_bytes()))
    with pytest.raises(AssemblyError, match="UNSAFE_INPUT_PATH"):
        read_sealed(root, SCHEMAS, bindings)
    (root / "manifest.json").unlink()  # synthetic fixture only
    with pytest.raises(AssemblyError, match="MISSING_OR_UNSAFE_FILE"):
        read_sealed(root, SCHEMAS, bindings)


@pytest.mark.parametrize("case", ["duplicate-member", "missing-member", "wrong-block", "test"])
def test_ambiguous_or_ineligible_split(intake: SealedIntake, case: str) -> None:
    manifest = split()
    row = manifest["memberships"][0]
    if case == "duplicate-member":
        manifest["memberships"].append(deepcopy(row))
        code = "AMBIGUOUS_SPLIT_MEMBERSHIP"
    elif case == "missing-member":
        manifest["memberships"] = []
        code = "MISSING_SPLIT_MEMBERSHIP"
    elif case == "wrong-block":
        manifest["ordered_time_blocks"][0]["end"] = format_utc(D)
        code = "OPPORTUNITY_CROSSES_SPLIT_BLOCK"
    else:
        row["split"] = "TEST_BENIGN"
        code = "DRAFT_REQUIRES_TRAIN_NORMAL"
    manifest = build_split_manifest(
        manifest["tenant_partitions"], manifest["ordered_time_blocks"], manifest["memberships"]
    )
    with pytest.raises(AssemblyError, match=code):
        assemble_draft(
            intake,
            D,
            plan(),
            manifest,
            environment="S",
            capture_contract_version="S",
            applicability=APPLICABILITY,
        )


def test_resource_samples_and_late_event_not_retroactively_repaired(intake: SealedIntake) -> None:
    resource = next(e for e in intake.events if e.telemetry_source == "SYSTEM_RESOURCE")
    samples = tuple(
        replace(
            resource,
            event_id=str(UUID(int=i + 100)),
            event_time=D - timedelta(seconds=3600 - i * 10),
            ingest_time=D - timedelta(seconds=3599 - i * 10),
        )
        for i in range(6)
    )
    late = replace(
        samples[-1], event_time=D - timedelta(seconds=1), ingest_time=D + timedelta(seconds=1)
    )
    result = assemble(replace(intake, events=(*samples, late)))
    assert result.model_input["values"][0][-1] == 6  # synthetic probe, not a resource feature
    assert result.model_input["values"][59][-1] is None
    assert result.model_input["availability_masks"][59][-1] == "LATE_OR_DROPPED"


def test_observed_zero_is_not_missing_and_bad_features_rejected(intake: SealedIntake) -> None:
    features = plan()
    zero = replace(
        features, reducers=tuple(replace(f, reduce=lambda _: 0) for f in features.reducers)
    )
    result = assemble_draft(
        intake,
        D,
        zero,
        split(),
        environment="S",
        capture_contract_version="S",
        applicability=APPLICABILITY,
    )
    assert result.model_input["values"][0] == [0] * 6
    assert result.model_input["availability_masks"][0] == ["OBSERVED"] * 6
    assert result.model_input["values"][1] == [None] * 6
    with pytest.raises(AssemblyError, match="FEATURE_SPEC_HASH"):
        assemble_draft(
            intake,
            D,
            replace(features, specification=b"tampered"),
            split(),
            environment="S",
            capture_contract_version="S",
            applicability=APPLICABILITY,
        )


def test_writer_rejects_leakage_and_source_overlap_before_effects(
    intake: SealedIntake, tmp_path: Path
) -> None:
    result = assemble(intake)
    before = {
        p.relative_to(intake.root): digest(p.read_bytes())
        for p in intake.root.rglob("*")
        if p.is_file()
    }
    with pytest.raises(AssemblyError, match="OUTPUT_INSIDE_SOURCE_EVIDENCE"):
        write_draft(intake.root / "new", result, intake, plan(), source_revision="a" * 64)
    leaked = replace(result, model_input={**result.model_input, "truth_class": "ATTACK"})
    with pytest.raises(ValueError, match="forbidden"):
        write_draft(tmp_path / "bad", leaked, intake, plan(), source_revision="a" * 64)
    assert not (tmp_path / "bad").exists()
    write_draft(tmp_path / "good", result, intake, plan(), source_revision="a" * 64)
    after = {
        p.relative_to(intake.root): digest(p.read_bytes())
        for p in intake.root.rglob("*")
        if p.is_file()
    }
    assert before == after
