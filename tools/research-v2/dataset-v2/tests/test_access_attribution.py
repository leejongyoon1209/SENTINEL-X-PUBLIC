import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sentinel_dataset_v2.access import (
    APPROVED_OPPORTUNITY_FIELDS,
    ForecastReceipt,
    ModelInputReader,
    RestrictedTargetReader,
    validate_model_facing_record,
)
from sentinel_dataset_v2.attribution import (
    Episode,
    exposure_evidence,
    validate_episode_collisions,
    validate_hard_negative_label,
)
from sentinel_dataset_v2.constants import EpisodeKind

D = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)


def model_record() -> dict[str, object]:
    return {
        "model_input_id": "m",
        "opportunity_id": "o",
        "representation_version": "behavioral-multivariate-v2.0.0",
        "feature_schema_version": "feature-spec-v2.0.0",
        "view_type": "TENANT",
        "context_start": "x",
        "context_end": "x",
        "target_start": "x",
        "target_end": "x",
        "forecast_fixed_time": "x",
        "score_available_time": "x",
        "values": [0] * 60,
        "availability_masks": [1] * 60,
        "time_offsets": list(range(60)),
    }


def episode(
    kind: EpisodeKind, start: datetime, end: datetime, condition: str | None = "V2-F1-CRED"
) -> Episode:
    return Episode(condition, kind, "TENANT", "scope", start, end, "run", "AUTHORIZED")


def test_model_reader_blocks_restricted_targets(tmp_path: Path) -> None:
    reader = ModelInputReader(tmp_path)
    assert "model-inputs" in reader.resolve("model-inputs/v/view/part.parquet").as_posix()
    with pytest.raises(PermissionError):
        reader.resolve("evaluation-targets/v/view/part.parquet")


def test_model_reader_blocks_truth_and_provenance_namespaces(tmp_path: Path) -> None:
    reader = ModelInputReader(tmp_path)
    for area in ("labels", "episodes", "provenance", "audit", "manifests"):
        with pytest.raises(PermissionError):
            reader.resolve(f"{area}/x")


def test_model_reader_rejects_traversal_absolute_and_direct_index(tmp_path: Path) -> None:
    reader = ModelInputReader(tmp_path)
    for path in (
        "model-inputs/../labels/secret.parquet",
        "model-inputs\\..\\provenance\\secret.parquet",
        str((tmp_path / "model-inputs/file").resolve()),
        "opportunities/opportunity-index.parquet",
    ):
        with pytest.raises(PermissionError):
            reader.resolve(path)


def test_opportunity_projection_exposes_only_approved_metadata(tmp_path: Path) -> None:
    reader = ModelInputReader(tmp_path)
    record = {field: field for field in APPROVED_OPPORTUNITY_FIELDS}
    record.update({"truth_class": "ATTACK", "tenant_scope": "secret", "split": "TEST_ATTACK"})
    projected = reader.project_opportunity_metadata(record)
    assert set(projected) == APPROVED_OPPORTUNITY_FIELDS
    assert not ({"truth_class", "tenant_scope", "split"} & set(projected))


def test_target_reader_requires_hash_and_matching_forecast_identity(tmp_path: Path) -> None:
    artifact = tmp_path / "forecast.json"
    artifact.write_bytes(b"immutable forecast")
    receipt = ForecastReceipt(
        "model-1",
        "opportunity-1",
        "2026-03-01T12:00:00.000000Z",
        artifact,
        hashlib.sha256(artifact.read_bytes()).hexdigest(),
    )
    reader = RestrictedTargetReader(tmp_path)
    kwargs = {
        "expected_model_input_id": "model-1",
        "expected_opportunity_id": "opportunity-1",
        "expected_forecast_fixed_time": "2026-03-01T12:00:00.000000Z",
    }
    assert (
        "evaluation-targets"
        in reader.resolve_after_forecast(
            "evaluation-targets/v/view/part.parquet", receipt, **kwargs
        ).as_posix()
    )
    target_record = {"model_input_id": "model-1", "opportunity_id": "opportunity-1"}
    reader.validate_target_record(target_record, receipt)
    with pytest.raises(ValueError):
        reader.validate_target_record({**target_record, "opportunity_id": "wrong"}, receipt)
    with pytest.raises(ValueError):
        reader.validate_target_record({**target_record, "truth_class": "ATTACK"}, receipt)
    for field, value in (
        ("expected_model_input_id", "wrong"),
        ("expected_opportunity_id", "wrong"),
        ("expected_forecast_fixed_time", "wrong"),
    ):
        mismatched = dict(kwargs)
        mismatched[field] = value
        with pytest.raises(ValueError):
            reader.resolve_after_forecast(
                "evaluation-targets/v/view/part.parquet", receipt, **mismatched
            )
    artifact.write_bytes(b"mutated")
    with pytest.raises(ValueError):
        reader.resolve_after_forecast("evaluation-targets/v/view/part.parquet", receipt, **kwargs)


def test_target_reader_rejects_restricted_path_traversal(tmp_path: Path) -> None:
    artifact = tmp_path / "forecast.json"
    artifact.write_bytes(b"forecast")
    receipt = ForecastReceipt(
        "m", "o", "t", artifact, hashlib.sha256(artifact.read_bytes()).hexdigest()
    )
    with pytest.raises(PermissionError):
        RestrictedTargetReader(tmp_path).resolve_after_forecast(
            "evaluation-targets/../labels/secret",
            receipt,
            expected_model_input_id="m",
            expected_opportunity_id="o",
            expected_forecast_fixed_time="t",
        )


def test_model_facing_rejects_restricted_fields_and_bucket_count() -> None:
    validate_model_facing_record(model_record())
    leaked = {**model_record(), "truth_class": "ATTACK"}
    with pytest.raises(ValueError):
        validate_model_facing_record(leaked)
    short = model_record()
    short["values"] = [0] * 59
    with pytest.raises(ValueError):
        validate_model_facing_record(short)


def test_invalid_episode_and_hard_negative_invariant() -> None:
    with pytest.raises(ValueError):
        episode(EpisodeKind.ATTACK, D, D)
    with pytest.raises(ValueError):
        episode(EpisodeKind.HARD_NEGATIVE, D, D + timedelta(seconds=1), "V2-F1-CRED")
    with pytest.raises(ValueError):
        episode(EpisodeKind.ATTACK, D, D + timedelta(seconds=1), "UNFROZEN")
    validate_hard_negative_label(
        {"truth_class": "BENIGN", "evaluation_cohort": "TEST_HARD_NEGATIVE", "condition_id": None}
    )
    with pytest.raises(ValueError):
        validate_hard_negative_label(
            {
                "truth_class": "ATTACK",
                "evaluation_cohort": "TEST_HARD_NEGATIVE",
                "condition_id": None,
            }
        )


def test_context_only_is_not_positive_and_target_overlap_is_positive() -> None:
    context_only = episode(EpisodeKind.ATTACK, D - timedelta(seconds=30), D)
    evidence = exposure_evidence(
        context_start=D - timedelta(hours=1),
        context_end=D,
        target_start=D,
        target_end=D + timedelta(seconds=60),
        opportunity_scope_type="TENANT",
        opportunity_scope_key="scope",
        episode=context_only,
    )
    assert evidence["context_overlap_duration_seconds"] == 30
    assert evidence["overlap_duration_seconds"] == 0
    assert evidence["is_positive"] is False
    target = episode(EpisodeKind.ATTACK, D + timedelta(seconds=59), D + timedelta(seconds=61))
    evidence = exposure_evidence(
        context_start=D - timedelta(hours=1),
        context_end=D,
        target_start=D,
        target_end=D + timedelta(seconds=60),
        opportunity_scope_type="TENANT",
        opportunity_scope_key="scope",
        episode=target,
    )
    assert evidence["overlap_duration_seconds"] == 1
    assert evidence["overlap_fraction"] == pytest.approx(1 / 60)
    assert evidence["is_positive"] is True


def test_subsecond_overlap_positive_and_exposure_bounded() -> None:
    target = episode(
        EpisodeKind.ATTACK,
        D + timedelta(seconds=59, microseconds=999999),
        D + timedelta(seconds=61),
    )
    evidence = exposure_evidence(
        context_start=D - timedelta(hours=1),
        context_end=D,
        target_start=D,
        target_end=D + timedelta(seconds=60),
        opportunity_scope_type="TENANT",
        opportunity_scope_key="scope",
        episode=target,
    )
    assert 0 < evidence["overlap_duration_seconds"] < 1
    assert 0 < evidence["overlap_fraction"] <= 1


def test_episode_starting_at_target_end_has_no_overlap() -> None:
    target = episode(EpisodeKind.ATTACK, D + timedelta(seconds=60), D + timedelta(seconds=61))
    evidence = exposure_evidence(
        context_start=D - timedelta(hours=1),
        context_end=D,
        target_start=D,
        target_end=D + timedelta(seconds=60),
        opportunity_scope_type="TENANT",
        opportunity_scope_key="scope",
        episode=target,
    )
    assert evidence["is_positive"] is False


def test_attribution_rejects_non_frozen_target_duration() -> None:
    target = episode(EpisodeKind.ATTACK, D, D + timedelta(seconds=60))
    with pytest.raises(ValueError):
        exposure_evidence(
            context_start=D - timedelta(hours=1),
            context_end=D,
            target_start=D,
            target_end=D + timedelta(seconds=61),
            opportunity_scope_type="TENANT",
            opportunity_scope_key="scope",
            episode=target,
        )
    with pytest.raises(ValueError):
        exposure_evidence(
            context_start=D - timedelta(minutes=59),
            context_end=D,
            target_start=D,
            target_end=D + timedelta(seconds=60),
            opportunity_scope_type="TENANT",
            opportunity_scope_key="scope",
            episode=target,
        )


def test_scope_mismatch_not_positive() -> None:
    target = episode(EpisodeKind.ATTACK, D, D + timedelta(seconds=60))
    evidence = exposure_evidence(
        context_start=D - timedelta(hours=1),
        context_end=D,
        target_start=D,
        target_end=D + timedelta(seconds=60),
        opportunity_scope_type="TENANT",
        opportunity_scope_key="other",
        episode=target,
    )
    assert evidence["is_positive"] is False


def test_attack_family_and_hard_negative_collisions_rejected() -> None:
    left = episode(EpisodeKind.ATTACK, D, D + timedelta(seconds=60), "V2-F1-CRED")
    right = episode(
        EpisodeKind.ATTACK, D + timedelta(seconds=30), D + timedelta(seconds=90), "V2-F2-ENUM"
    )
    with pytest.raises(ValueError):
        validate_episode_collisions([left, right])
    same_family = episode(
        EpisodeKind.ATTACK,
        D + timedelta(seconds=30),
        D + timedelta(seconds=90),
        "V2-F1-CRED",
    )
    with pytest.raises(ValueError):
        validate_episode_collisions([left, same_family])
    hard_negative = episode(
        EpisodeKind.HARD_NEGATIVE, D + timedelta(seconds=30), D + timedelta(seconds=90), None
    )
    with pytest.raises(ValueError):
        validate_episode_collisions([left, hard_negative])
    validate_episode_collisions(
        [
            left,
            episode(
                EpisodeKind.ATTACK,
                D + timedelta(seconds=60),
                D + timedelta(seconds=90),
                "V2-F2-ENUM",
            ),
        ]
    )
