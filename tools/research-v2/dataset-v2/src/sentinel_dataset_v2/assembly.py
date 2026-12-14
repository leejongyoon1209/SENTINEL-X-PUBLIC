"""Causal DRAFT assembly using declared reducers, not invented research features.

No frozen per-feature formulas exist in this repository yet. Consequently this
entrypoint cannot emit GENERATED/VALIDATED/FROZEN or select a production formula.
Reducers are trusted local implementation code, not an untrusted plugin sandbox.
"""

from __future__ import annotations

import importlib
import math
import sys
from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

from .access import validate_model_facing_record
from .canonical import canonical_bytes, canonical_sha256, format_utc, parse_utc
from .constants import (
    CONTEXT_SPECIFICATION,
    PRIMARY_TELEMETRY_SOURCES,
    REPRESENTATION_VERSION,
    TARGET_SPECIFICATION,
    Availability,
    Split,
    ViewType,
)
from .identity import OpportunityIdentity, model_input_id
from .integrity import integrity_records, logical_fingerprint
from .reduction import FeatureValue, ReductionSlot
from .schemas import SCHEMA_DIR, validate, validate_feature_spec_for_final_build
from .sealed import SealedIntake, digest, require
from .splits import (
    NormalBlock,
    assign_normal_blocks,
    build_split_manifest,
    tenant_partition,
)
from .telemetry import CanonicalTelemetryEvent
from .time_contract import OpportunityTimes

type Reducer = Callable[[tuple[Mapping[str, Any], ...]], float | int | None]


@dataclass(frozen=True)
class FeatureReducer:
    namespace: str
    name: str
    reduce: Reducer
    slot_reduce: Callable[[ReductionSlot], FeatureValue] | None = None


@dataclass(frozen=True)
class FeaturePlan:
    metadata: dict[str, Any]
    specification: bytes
    reducers: tuple[FeatureReducer, ...]
    coverage_report: dict[str, Any] | None = None

    def validate(self) -> None:
        validate("feature-spec-metadata-v2.0.0", self.metadata)
        require(
            digest(self.specification) == self.metadata["specification_hash"], "FEATURE_SPEC_HASH"
        )
        require(
            {f.namespace for f in self.reducers} == set(PRIMARY_TELEMETRY_SOURCES),
            "SIX_FEATURE_NAMESPACES_REQUIRED",
        )
        names = [(f.namespace, f.name) for f in self.reducers]
        require(
            len(names) == len(set(names)) and all(name for _, name in names),
            "DUPLICATE_OR_EMPTY_FEATURE",
        )


@dataclass(frozen=True)
class AssemblyResult:
    model_input: dict[str, Any]
    target: dict[str, Any]
    opportunity: dict[str, Any]
    split_manifest: dict[str, Any]
    audit: dict[str, Any]


def _validate_splits(
    split_manifest: dict[str, Any],
    identity: str,
    tenant: str,
    times: OpportunityTimes,
) -> dict[str, Any]:
    validate("split-manifest-v2.0.0", split_manifest)
    rebuilt = build_split_manifest(
        split_manifest["tenant_partitions"],
        split_manifest["ordered_time_blocks"],
        split_manifest["memberships"],
    )
    require(rebuilt["group_hash"] == split_manifest["group_hash"], "SPLIT_GROUP_HASH")
    require(split_manifest["seed_domains"] == rebuilt["seed_domains"], "SPLIT_SEED_DOMAINS")
    ids = [m["opportunity_id"] for m in split_manifest["memberships"]]
    require(all(m["split"] in set(Split) for m in split_manifest["memberships"]), "INVALID_SPLIT")
    require(len(ids) == len(set(ids)), "AMBIGUOUS_SPLIT_MEMBERSHIP")
    rows = [m for m in split_manifest["memberships"] if m["opportunity_id"] == identity]
    require(len(rows) == 1, "MISSING_SPLIT_MEMBERSHIP")
    row = rows[0]
    require(row["tenant_scope"] == tenant, "SPLIT_TENANT_BINDING")
    # This is feature-development assembly only: never inspect TEST or truth.
    require(
        row["split"] == "TRAIN_NORMAL" and row.get("episode_kind") is None,
        "DRAFT_REQUIRES_TRAIN_NORMAL",
    )
    blocks = split_manifest["ordered_time_blocks"]
    parsed = [
        NormalBlock(
            b["block_id"], format_utc(parse_utc(b["start"])), format_utc(parse_utc(b["end"]))
        )
        for b in blocks
    ]
    require(len({b.block_id for b in parsed}) == len(parsed), "DUPLICATE_TIME_BLOCK")
    assigned = assign_normal_blocks(parsed, tenant_partition(tenant))
    containing = [
        b
        for b in parsed
        if parse_utc(b.start) <= times.context_start and times.target_end <= parse_utc(b.end)
    ]
    require(
        len(containing) == 1 and assigned[containing[0].block_id] == row["split"],
        "OPPORTUNITY_CROSSES_SPLIT_BLOCK",
    )
    return split_manifest


def assemble_draft(
    intake: SealedIntake,
    decision_time: datetime,
    features: FeaturePlan,
    split_manifest: dict[str, Any],
    *,
    environment: str,
    capture_contract_version: str,
    applicability: dict[str, str],
    lifecycle_state: str = "DRAFT",
) -> AssemblyResult:
    """One TENANT opportunity; no cross-tenant/null-tenant service inference.

    Source observations are bucketed first. Reducers receive only eligible
    source payloads for their own source/bucket, never target in a context call,
    identifiers, provenance or labels. Absent observations remain non-values.
    OBSERVED_EMPTY is unsupported until an authoritative coverage adapter exists.
    """
    features.validate()
    if lifecycle_state != "DRAFT":
        validate_feature_spec_for_final_build(features.metadata)
        require(False, "FINAL_FEATURE_FORMULAS_AND_FREEZE_EVIDENCE_UNAVAILABLE")
    times = OpportunityTimes.from_decision_time(decision_time)
    require(
        parse_utc(intake.manifest["started_at"]) <= times.context_start,
        "INCOMPLETE_LEADING_CONTEXT",
    )
    require(bool(environment) and bool(capture_contract_version), "MISSING_CAPTURE_SCOPE")
    require(set(applicability) == set(PRIMARY_TELEMETRY_SOURCES), "SOURCE_APPLICABILITY")
    for state in applicability.values():
        require(
            state
            in {
                "OBSERVED",
                "NOT_APPLICABLE",
                "NOT_INSTRUMENTED",
                "FAILED_COLLECTION",
                "CENSORED_BY_CONTROL",
                "UNKNOWN",
            },
            "UNSUPPORTED_COVERAGE_CLAIM",
        )
    identity = OpportunityIdentity(
        UUID(intake.bindings.tenant_scope),
        ViewType.TENANT,
        None,
        times.context_start,
        times.decision_time,
    )
    oid = str(identity.identifier())
    mid = str(model_input_id(identity.identifier(), features.metadata["feature_schema_version"]))
    _validate_splits(split_manifest, oid, intake.bindings.tenant_scope, times)
    buckets: list[dict[str, list[CanonicalTelemetryEvent]]] = [
        {source: [] for source in PRIMARY_TELEMETRY_SOURCES} for _ in range(61)
    ]
    late: set[tuple[int, str]] = set()
    excluded: list[dict[str, str]] = []
    for event in intake.events:
        in_window = times.context_start <= event.event_time < times.target_end
        if not in_window:
            reason = "OUTSIDE_OPPORTUNITY"
        else:
            index = int((event.event_time - times.context_start).total_seconds() // 60)
            eligible = (
                times.context_event_available(event.event_time, event.ingest_time)
                if index < 60
                else times.target_event_available(event.event_time, event.ingest_time)
            )
            if eligible:
                buckets[index][event.telemetry_source].append(event)
                continue
            reason = "LATE_OR_DROPPED"
            late.add((index, event.telemetry_source))
        excluded.append(
            {
                "telemetry_source": event.telemetry_source,
                "event_id": event.event_id,
                "reason": reason,
            }
        )
    values: list[list[float | int | None]] = []
    masks: list[list[str]] = []
    feature_findings: list[dict[str, Any]] = []
    for index, bucket in enumerate(buckets):
        row: list[float | int | None] = []
        row_masks: list[str] = []
        for feature in features.reducers:
            events = bucket[feature.namespace]
            if feature.slot_reduce is not None:
                epoch = intake.bindings.pseudonym_epochs["account"]
                start = times.context_start + timedelta(seconds=index * 60)
                slot = ReductionSlot(
                    feature.namespace,
                    tuple(deepcopy(events)),
                    start,
                    start + timedelta(seconds=60),
                    times.decision_time if index < 60 else times.score_available_time,
                    canonical_sha256(asdict(intake.bindings)),
                    intake.bindings.tenant_scope,
                    ViewType.TENANT,
                    (epoch["key_version"], epoch["key_epoch"]),
                    applicability[feature.namespace],
                )
                reduced = feature.slot_reduce(slot)
                reduced.validate()
                row.append(reduced.value)
                row_masks.append(reduced.state.value)
                feature_findings.append(
                    {
                        "slot": index,
                        "feature": feature.name,
                        "state": reduced.state.value,
                        "reason": reduced.reason,
                        "coverage_evidence_sha256": reduced.evidence_sha256,
                    }
                )
                continue
            require(
                not any(e.availability == "OBSERVED_EMPTY" for e in events),
                "UNSUPPORTED_COVERAGE_CLAIM",
            )
            applicable = applicability[feature.namespace]
            observed = [e for e in events if e.availability == Availability.OBSERVED]
            require(not observed or applicable == "OBSERVED", "APPLICABILITY_CONTRADICTION")
            value: float | int | None = None
            if applicable != "OBSERVED":
                state = applicable
            elif observed:
                value = feature.reduce(tuple(deepcopy(e.source_payload) for e in observed))
                require(
                    value is None or (type(value) in {float, int} and math.isfinite(value)),
                    "NON_NUMERIC_OR_NONFINITE_FEATURE",
                )
                state = "OBSERVED" if value is not None else "UNKNOWN"
            elif (index, feature.namespace) in late:
                state = "LATE_OR_DROPPED"
            else:
                states = {e.availability for e in events}
                require("OBSERVED_EMPTY" not in states, "UNSUPPORTED_COVERAGE_CLAIM")
                state = next(iter(states)) if len(states) == 1 else "UNKNOWN"
            row.append(value)
            row_masks.append(state)
        values.append(row)
        masks.append(row_masks)
    common: dict[str, Any] = {
        "model_input_id": mid,
        "opportunity_id": oid,
        "representation_version": REPRESENTATION_VERSION,
        "feature_schema_version": features.metadata["feature_schema_version"],
        "view_type": "TENANT",
        "target_start": format_utc(times.target_start),
        "target_end": format_utc(times.target_end),
        "score_available_time": format_utc(times.score_available_time),
    }
    model_input = {
        **common,
        "context_start": format_utc(times.context_start),
        "context_end": format_utc(times.context_end),
        "forecast_fixed_time": format_utc(times.forecast_fixed_time),
        "values": values[:60],
        "availability_masks": masks[:60],
        "time_offsets": list(range(-3600, 0, 60)),
    }
    target = {**common, "target_values": values[60:], "target_availability_masks": masks[60:]}
    opportunity = {
        **identity.material(),
        "opportunity_id": oid,
        "context_end": format_utc(times.context_end),
        "target_start": common["target_start"],
        "target_end": common["target_end"],
        "forecast_fixed_time": model_input["forecast_fixed_time"],
        "score_available_time": common["score_available_time"],
        "eligibility": "INELIGIBLE",
        "ineligibility_reason": "DRAFT_FEATURE_SPEC_AND_COVERAGE_NOT_ACCEPTED",
        "key_epoch": None,
        "environment": environment,
        "capture_contract_version": capture_contract_version,
    }
    del opportunity["dataset_protocol_version"], opportunity["opportunity_contract_version"]
    validate_model_facing_record(model_input)
    validate("model-input-metadata-v2.0.0", model_input)
    validate("evaluation-target-metadata-v2.0.0", target)
    validate("opportunity-index-v2.0.0", opportunity)
    return AssemblyResult(
        model_input,
        target,
        opportunity,
        split_manifest,
        {
            "lifecycle_state": "DRAFT",
            "scientific_acceptance": "NOT_ACCEPTED",
            "collection_completeness": "NOT_PROVEN",
            "authenticity": "NOT_PROVEN",
            "duplicate_arrivals": intake.duplicate_arrivals,
            "excluded_events": excluded,
            "feature_order": [
                {"namespace": f.namespace, "name": f.name} for f in features.reducers
            ],
            "original_events": list(intake.lineage),
            "input_bindings": asdict(intake.bindings),
            "applicability": dict(applicability),
            "feature_findings": feature_findings,
            "separate_service_events": [
                {
                    "telemetry_source": e.telemetry_source,
                    "event_id": e.event_id,
                    "source_payload_sha256": e.source_payload_sha256,
                    "reason": "NULL_TENANT_SERVICE_NOT_MERGED",
                }
                for e in intake.service_events
            ],
            "existing_coverage_reconciliation": deepcopy(features.coverage_report),
        },
    )


def write_draft(
    root: Path,
    result: AssemblyResult,
    intake: SealedIntake,
    features: FeaturePlan,
    *,
    source_revision: str,
    git_revision: str = "UNRECORDED_DRAFT",
) -> dict[str, Any]:
    """Exclusive fresh output; never delete failures or change source evidence.

    DRAFT references original sealed input bytes rather than fabricating raw
    records, labels, episodes, acquisition approval or final freeze findings.
    """
    require(not root.exists(), "OUTPUT_ROOT_ALREADY_EXISTS")
    require(
        intake.root not in root.resolve().parents and root.resolve() != intake.root,
        "OUTPUT_INSIDE_SOURCE_EVIDENCE",
    )
    features.validate()
    validate_model_facing_record(result.model_input)
    validate("model-input-metadata-v2.0.0", result.model_input)
    validate("evaluation-target-metadata-v2.0.0", result.target)
    require(result.audit["lifecycle_state"] == "DRAFT", "OUTPUT_LIFECYCLE")
    require(
        all(
            result.model_input[key] == result.target[key]
            for key in (
                "opportunity_id",
                "model_input_id",
                "feature_schema_version",
                "target_start",
                "target_end",
                "score_available_time",
                "view_type",
                "representation_version",
            )
        ),
        "OUTPUT_TARGET_BINDING",
    )
    require(
        result.opportunity["opportunity_id"] == result.model_input["opportunity_id"],
        "OUTPUT_OPPORTUNITY_BINDING",
    )
    for values, masks in (
        (result.model_input["values"], result.model_input["availability_masks"]),
        (result.target["target_values"], result.target["target_availability_masks"]),
    ):
        for row, row_masks in zip(values, masks, strict=True):
            require(len(row) == len(row_masks) == len(features.reducers), "OUTPUT_FEATURE_SHAPE")
            for value, mask in zip(row, row_masks, strict=True):
                require(mask in set(Availability), "OUTPUT_AVAILABILITY")
                require(
                    (value is None and mask not in {"OBSERVED", "OBSERVED_EMPTY"})
                    or (
                        type(value) in {float, int}
                        and math.isfinite(value)
                        and (mask == "OBSERVED" or (mask == "OBSERVED_EMPTY" and value == 0))
                    ),
                    "OUTPUT_VALUE_MASK",
                )
    # Import/build tables before creating any directory; no environment changes.
    arrow = importlib.import_module("pyarrow")
    require(arrow.__version__ == "24.0.0", "WRITER_VERSION_MISMATCH")
    parquet = importlib.import_module("pyarrow.parquet")
    rows = {
        "opportunities/opportunity-index.parquet": result.opportunity,
        f"model-inputs/{REPRESENTATION_VERSION}/TENANT/part-00000.parquet": result.model_input,
        f"evaluation-targets/{REPRESENTATION_VERSION}/TENANT/part-00000.parquet": result.target,
    }
    tables = {name: arrow.Table.from_pylist([row]) for name, row in rows.items()}
    root.mkdir(parents=False, exist_ok=False)
    for name, table in tables.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        parquet.write_table(table, path, compression="NONE", version="2.6")
    documents = {
        "audit/assembly.json": result.audit,
        "manifests/split-manifest.json": result.split_manifest,
        "config/feature-spec-metadata.json": features.metadata,
        "config/assembly-config.json": {
            "opportunity": result.opportunity,
            "input_bindings": asdict(intake.bindings),
            "applicability": result.audit["applicability"],
            "feature_order": result.audit["feature_order"],
            "writer": {"pyarrow": arrow.__version__, "parquet": "2.6", "compression": "NONE"},
        },
    }
    for name, document in documents.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(canonical_bytes(document) + b"\n")
    (root / "config/feature-spec.original").write_bytes(features.specification)
    config_hash = canonical_sha256(documents["config/assembly-config.json"])
    split_hash = canonical_sha256(result.split_manifest)
    spec_hash = features.metadata["specification_hash"]
    schema_records: list[dict[str, str | int]] = []
    for directory, prefix in (
        (SCHEMA_DIR, "tools/research-v2/dataset-v2/schemas"),
        (intake.schema_dir, "packages/event-schemas/schemas"),
    ):
        schema_records.extend(
            {**r, "path": f"{prefix}/{r['path']}"} for r in integrity_records(directory)
        )
    schema_hash = canonical_sha256(sorted(schema_records, key=lambda r: str(r["path"])))
    fingerprint = logical_fingerprint(
        generation_or_capture_config_hash=config_hash,
        parent_lineage=[intake.bindings.manifest_sha256],
        raw_source_manifest_hashes={"collector": intake.bindings.manifest_sha256},
        representation_spec_hash=canonical_sha256(
            {
                "representation_version": REPRESENTATION_VERSION,
                "context_specification": CONTEXT_SPECIFICATION,
                "target_specification": TARGET_SPECIFICATION,
            }
        ),
        schema_bundle_hash=schema_hash,
        source_revision_hash=canonical_sha256(
            {"git_revision": git_revision, "assembly_source_sha256": source_revision}
        ),
        split_manifest_hash=split_hash,
        feature_spec_hash=spec_hash,
    )
    records = integrity_records(root)
    manifest = {
        "dataset_name": "security-telemetry-v2",
        "dataset_protocol_version": "2.0.0",
        "lifecycle_state": "DRAFT",
        "git_revision": git_revision,
        "config_hash": config_hash,
        "schema_bundle_hash": schema_hash,
        "feature_spec_hash": spec_hash,
        "split_manifest_hash": split_hash,
        "file_hash_map": {r["path"]: {"sha256": r["sha256"], "bytes": r["bytes"]} for r in records},
        "logical_fingerprint": fingerprint,
        "dependency_versions": {
            "pyarrow": arrow.__version__,
            "numpy": importlib.import_module("numpy").__version__,
            "python": sys.version,
            "assembly_source_sha256": source_revision,
        },
        "prng": "NumPy PCG64DXSM",
        "parent_lineage": [intake.bindings.manifest_sha256],
        "freeze_timestamp": None,
    }
    validate("dataset-manifest-v2.0.0", manifest)
    (root / "manifests/dataset-manifest.json").write_bytes(canonical_bytes(manifest) + b"\n")
    lines = [f"{r['sha256']}  {r['path']}\n" for r in records]
    (root / "manifests/SHA256SUMS.txt").write_bytes("".join(lines).encode())
    return manifest
