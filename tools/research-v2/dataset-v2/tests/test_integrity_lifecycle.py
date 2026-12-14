from pathlib import Path

import pytest

from sentinel_dataset_v2.audits import (
    REQUIRED_FREEZE_GATES,
    AuditResult,
    AuditStatus,
    BuildIdentity,
    FreezeGateEvidence,
    LifecycleState,
    transition,
)
from sentinel_dataset_v2.build import ImmutableBuild
from sentinel_dataset_v2.canonical import canonical_bytes
from sentinel_dataset_v2.integrity import (
    bundle_hash,
    hash_file,
    integrity_records,
    logical_fingerprint,
)


def fingerprint(freeze_timestamp: str | None = None) -> str:
    return logical_fingerprint(
        generation_or_capture_config_hash="a" * 64,
        parent_lineage=[],
        raw_source_manifest_hashes={},
        representation_spec_hash="b" * 64,
        schema_bundle_hash="c" * 64,
        source_revision_hash="d" * 64,
        split_manifest_hash="e" * 64,
        feature_spec_hash="f" * 64,
        freeze_timestamp=freeze_timestamp,
    )


def build_identity(marker: str = "a") -> BuildIdentity:
    return BuildIdentity("build-1", *(marker * 64 for _ in range(5)))


def passing_gates(identity: BuildIdentity) -> list[FreezeGateEvidence]:
    return [
        FreezeGateEvidence.create(
            gate, AuditStatus.PASS, identity, {"report_sha256": f"{index:064x}"}
        )
        for index, gate in enumerate(REQUIRED_FREEZE_GATES, start=1)
    ]


def test_file_hash_and_bundle_stability(tmp_path: Path) -> None:
    (tmp_path / "b.txt").write_bytes(b"b")
    (tmp_path / "a.txt").write_bytes(b"a")
    assert hash_file(tmp_path / "a.txt") == {
        "sha256": "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
        "bytes": 1,
    }
    assert [row["path"] for row in integrity_records(tmp_path)] == ["a.txt", "b.txt"]
    assert bundle_hash(tmp_path) == bundle_hash(tmp_path)


def test_integrity_is_root_independent_and_changes_with_bytes(tmp_path: Path) -> None:
    left = tmp_path / "left"
    right = tmp_path / "right"
    left.mkdir()
    right.mkdir()
    (left / "payload").write_bytes(b"same")
    (right / "payload").write_bytes(b"same")
    assert integrity_records(left) == integrity_records(right)
    assert bundle_hash(left) == bundle_hash(right)
    (right / "payload").write_bytes(b"changed")
    assert bundle_hash(left) != bundle_hash(right)


def test_self_hash_exclusion(tmp_path: Path) -> None:
    (tmp_path / "manifests").mkdir()
    (tmp_path / "manifests/dataset-manifest.json").write_text("self")
    (tmp_path / "manifests/SHA256SUMS.txt").write_text("self")
    (tmp_path / "payload").write_text("x")
    assert [row["path"] for row in integrity_records(tmp_path)] == ["payload"]


def test_fingerprint_stable_and_ignores_freeze_timestamp() -> None:
    assert fingerprint() == fingerprint("2099-01-01T00:00:00Z")
    assert len(fingerprint()) == 64


def test_canonical_manifest_serialization() -> None:
    assert (
        canonical_bytes({"files": [{"path": "z"}, {"path": "a"}]})
        == b'{"files":[{"path":"z"},{"path":"a"}]}'
    )


def test_illegal_lifecycle_and_missing_freeze_gates() -> None:
    with pytest.raises(ValueError):
        transition(LifecycleState.DRAFT, LifecycleState.FROZEN)
    with pytest.raises(ValueError):
        transition(LifecycleState.VALIDATED, LifecycleState.FROZEN)
    identity = build_identity()
    with pytest.raises(ValueError):
        transition(
            LifecycleState.VALIDATED,
            LifecycleState.FROZEN,
            build_identity=identity,
            gate_evidence=[],
        )
    assert (
        transition(
            LifecycleState.VALIDATED,
            LifecycleState.FROZEN,
            build_identity=identity,
            gate_evidence=passing_gates(identity),
        )
        is LifecycleState.FROZEN
    )


def test_freeze_gate_evidence_is_unique_pass_and_build_bound() -> None:
    identity = build_identity()
    gates = passing_gates(identity)
    with pytest.raises(ValueError):
        transition(
            LifecycleState.VALIDATED,
            LifecycleState.FROZEN,
            build_identity=identity,
            gate_evidence=[*gates, gates[0]],
        )
    wrong_build = build_identity("b")
    with pytest.raises(ValueError):
        transition(
            LifecycleState.VALIDATED,
            LifecycleState.FROZEN,
            build_identity=wrong_build,
            gate_evidence=gates,
        )
    failed = [*gates]
    failed[0] = FreezeGateEvidence.create(
        failed[0].gate,
        AuditStatus.NOT_RUN,
        identity,
        {"reason": "not executed"},
    )
    with pytest.raises(ValueError):
        transition(
            LifecycleState.VALIDATED,
            LifecycleState.FROZEN,
            build_identity=identity,
            gate_evidence=failed,
        )
    with pytest.raises(ValueError):
        FreezeGateEvidence(
            REQUIRED_FREEZE_GATES[0],
            AuditStatus.PASS,
            identity,
            {"report_sha256": "1" * 64},
            "0" * 64,
        )


def test_parent_lineage_is_validated() -> None:
    def with_lineage(lineage: list[str]) -> str:
        return logical_fingerprint(
            generation_or_capture_config_hash="a" * 64,
            parent_lineage=lineage,
            raw_source_manifest_hashes={},
            representation_spec_hash="b" * 64,
            schema_bundle_hash="c" * 64,
            source_revision_hash="d" * 64,
            split_manifest_hash="e" * 64,
            feature_spec_hash="f" * 64,
        )

    with pytest.raises(ValueError):
        with_lineage(["not-a-hash"])
    with pytest.raises(ValueError):
        with_lineage(["1" * 64, "1" * 64])


def test_logical_fingerprint_rejects_workspace_paths_as_source_keys() -> None:
    with pytest.raises(ValueError):
        logical_fingerprint(
            generation_or_capture_config_hash="a" * 64,
            parent_lineage=[],
            raw_source_manifest_hashes={"C:\\local\\raw": "1" * 64},
            representation_spec_hash="b" * 64,
            schema_bundle_hash="c" * 64,
            source_revision_hash="d" * 64,
            split_manifest_hash="e" * 64,
            feature_spec_hash="f" * 64,
        )


def test_not_run_and_blocked_cannot_masquerade_as_pass() -> None:
    result = AuditResult("source_coverage", AuditStatus.NOT_RUN, {}, "collector not implemented")
    assert result.status is AuditStatus.NOT_RUN
    with pytest.raises(ValueError):
        AuditResult("source_coverage", AuditStatus.BLOCKED, {})


def test_immutable_destination_refusal_and_promotion(tmp_path: Path) -> None:
    destination = tmp_path / "candidate"
    with ImmutableBuild(destination) as build:
        (build.staging / "payload").write_text("immutable")
        assert build.promote() == destination
    assert (destination / "payload").read_text() == "immutable"
    with pytest.raises(FileExistsError):
        ImmutableBuild(destination)
