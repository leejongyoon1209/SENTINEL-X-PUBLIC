"""Machine-readable audit evidence and fail-closed lifecycle transitions."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from .canonical import canonical_sha256

_SHA256_LENGTH = 64


class AuditStatus(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_RUN = "NOT_RUN"
    BLOCKED = "BLOCKED"


AUDIT_NAMES = frozenset(
    {
        "schema_validation",
        "split_disjointness",
        "label_provenance_separation",
        "tenant_leakage",
        "time_leakage",
        "seed_template_leakage",
        "duplicate_handling",
        "late_out_of_order_behavior",
        "missingness",
        "attack_attribution",
        "hard_negative_benign_invariant",
        "production_offline_parity",
        "privacy_secret_scan",
        "source_coverage",
        "checksums",
        "logical_fingerprint",
        "sealed_test_access",
    }
)


@dataclass(frozen=True)
class AuditResult:
    name: str
    status: AuditStatus
    evidence: dict[str, Any]
    blocker: str | None = None

    def __post_init__(self) -> None:
        if self.name not in AUDIT_NAMES:
            raise ValueError(f"unknown audit: {self.name}")
        if self.status in {AuditStatus.NOT_RUN, AuditStatus.BLOCKED} and not self.blocker:
            raise ValueError("NOT_RUN/BLOCKED audit requires an explicit reason")


class LifecycleState(StrEnum):
    DRAFT = "DRAFT"
    GENERATED = "GENERATED"
    VALIDATED = "VALIDATED"
    FROZEN = "FROZEN"
    REJECTED = "REJECTED"


REQUIRED_FREEZE_GATES = (
    "schemas",
    "privacy_secret_and_rare_pattern_review",
    "counts_coverage_missingness",
    "duplicate_resolution",
    "late_out_of_order_watermark",
    "trusted_correlation_coverage",
    "split_and_group_disjointness",
    "temporal_and_future_leakage",
    "model_reader_and_forecast_target_boundary",
    "single_field_and_generator_leakage",
    "attack_attribution_boundaries",
    "episode_collision_absence",
    "hard_negative_benign_invariant",
    "production_offline_parity",
    "train_only_preprocessing",
    "validation_only_calibration",
    "sealed_test_access",
    "deterministic_regeneration_and_checksums",
    "fingerprint_and_manifest_reproduction",
    "condition_specific_blockers",
)
_TRANSITIONS = {
    LifecycleState.DRAFT: {LifecycleState.GENERATED, LifecycleState.REJECTED},
    LifecycleState.GENERATED: {LifecycleState.VALIDATED, LifecycleState.REJECTED},
    LifecycleState.VALIDATED: {LifecycleState.FROZEN, LifecycleState.REJECTED},
    LifecycleState.FROZEN: set(),
    LifecycleState.REJECTED: set(),
}


@dataclass(frozen=True)
class BuildIdentity:
    build_id: str
    logical_fingerprint: str
    config_hash: str
    schema_bundle_hash: str
    split_manifest_hash: str
    feature_spec_hash: str

    def __post_init__(self) -> None:
        if not self.build_id:
            raise ValueError("build_id is required")
        for field in (
            "logical_fingerprint",
            "config_hash",
            "schema_bundle_hash",
            "split_manifest_hash",
            "feature_spec_hash",
        ):
            value = getattr(self, field)
            if len(value) != _SHA256_LENGTH or any(c not in "0123456789abcdef" for c in value):
                raise ValueError(f"{field} must be a lowercase SHA-256")


@dataclass(frozen=True)
class FreezeGateEvidence:
    gate: str
    status: AuditStatus
    build_identity: BuildIdentity
    evidence: dict[str, Any]
    evidence_hash: str

    def __post_init__(self) -> None:
        if self.gate not in REQUIRED_FREEZE_GATES:
            raise ValueError(f"unknown freeze gate: {self.gate}")
        if not self.evidence:
            raise ValueError("freeze gate evidence payload must not be empty")
        if len(self.evidence_hash) != _SHA256_LENGTH or any(
            c not in "0123456789abcdef" for c in self.evidence_hash
        ):
            raise ValueError("evidence_hash must be a lowercase SHA-256")
        if self.evidence_hash != canonical_sha256(self.material()):
            raise ValueError("evidence_hash does not bind the canonical gate evidence")

    def material(self) -> dict[str, Any]:
        return self._material(self.gate, self.status, self.build_identity, self.evidence)

    @staticmethod
    def _material(
        gate: str,
        status: AuditStatus,
        build_identity: BuildIdentity,
        evidence: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "build_identity": {
                "build_id": build_identity.build_id,
                "config_hash": build_identity.config_hash,
                "feature_spec_hash": build_identity.feature_spec_hash,
                "logical_fingerprint": build_identity.logical_fingerprint,
                "schema_bundle_hash": build_identity.schema_bundle_hash,
                "split_manifest_hash": build_identity.split_manifest_hash,
            },
            "evidence": evidence,
            "gate": gate,
            "status": status.value,
        }

    @classmethod
    def create(
        cls,
        gate: str,
        status: AuditStatus,
        build_identity: BuildIdentity,
        evidence: dict[str, Any],
    ) -> FreezeGateEvidence:
        evidence_hash = canonical_sha256(cls._material(gate, status, build_identity, evidence))
        return cls(gate, status, build_identity, evidence, evidence_hash)


def transition(
    current: LifecycleState,
    target: LifecycleState,
    *,
    build_identity: BuildIdentity | None = None,
    gate_evidence: list[FreezeGateEvidence] | None = None,
) -> LifecycleState:
    if target not in _TRANSITIONS[current]:
        raise ValueError(f"illegal lifecycle transition: {current} -> {target}")
    if target is LifecycleState.FROZEN:
        if build_identity is None:
            raise ValueError("FROZEN requires the exact candidate build identity")
        evidence: dict[str, FreezeGateEvidence] = {}
        for record in gate_evidence or []:
            if record.gate in evidence:
                raise ValueError(f"duplicate freeze gate evidence: {record.gate}")
            if record.build_identity != build_identity:
                raise ValueError(f"freeze gate belongs to a different build: {record.gate}")
            evidence[record.gate] = record
        missing_or_failed = [
            gate
            for gate in REQUIRED_FREEZE_GATES
            if gate not in evidence or evidence[gate].status is not AuditStatus.PASS
        ]
        if missing_or_failed:
            raise ValueError(f"FROZEN blocked by gates: {missing_or_failed}")
    return target
