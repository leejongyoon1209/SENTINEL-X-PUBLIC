from copy import deepcopy

import pytest
from jsonschema import ValidationError

from sentinel_dataset_v2.schemas import (
    validate,
    validate_all_schemas,
    validate_feature_spec_for_final_build,
)


def record() -> dict[str, object]:
    return {
        "model_input_id": "00000000-0000-4000-8000-000000000001",
        "opportunity_id": "00000000-0000-4000-8000-000000000002",
        "representation_version": "behavioral-multivariate-v2.0.0",
        "feature_schema_version": "feature-spec-v2.0.0",
        "view_type": "TENANT",
        "context_start": "2026-01-01T00:00:00.000000Z",
        "context_end": "2026-01-01T01:00:00.000000Z",
        "target_start": "2026-01-01T01:00:00.000000Z",
        "target_end": "2026-01-01T01:01:00.000000Z",
        "forecast_fixed_time": "2026-01-01T01:00:00.000000Z",
        "score_available_time": "2026-01-01T01:03:00.000000Z",
        "values": [0] * 60,
        "availability_masks": [1] * 60,
        "time_offsets": list(range(60)),
    }


def test_schema_bundle_is_valid() -> None:
    validate_all_schemas()


def test_model_schema_accepts_only_model_namespace() -> None:
    validate("model-input-metadata-v2.0.0", record())
    leaked = deepcopy(record())
    leaked["truth_class"] = "ATTACK"
    with pytest.raises(ValidationError):
        validate("model-input-metadata-v2.0.0", leaked)
    wrong = deepcopy(record())
    wrong["values"] = [0] * 59
    with pytest.raises(ValidationError):
        validate("model-input-metadata-v2.0.0", wrong)
    noncanonical_time = deepcopy(record())
    noncanonical_time["context_start"] = "2026-01-01T09:00:00+09:00"
    with pytest.raises(ValidationError):
        validate("model-input-metadata-v2.0.0", noncanonical_time)


def test_invalid_uuid_and_unknown_schema_version_fail_closed() -> None:
    invalid_uuid = deepcopy(record())
    invalid_uuid["model_input_id"] = "not-a-uuid"
    with pytest.raises(ValidationError):
        validate("model-input-metadata-v2.0.0", invalid_uuid)
    with pytest.raises(FileNotFoundError):
        validate("model-input-metadata-v9.9.9", record())


def test_integrity_schema_rejects_absolute_traversal_backslash_and_self_hash() -> None:
    valid = [{"path": "canonical/AUTH/part-000.parquet", "sha256": "a" * 64, "bytes": 1}]
    validate("file-integrity-v2.0.0", valid)
    for path in (
        "/absolute/file",
        "../escape",
        "canonical\\AUTH\\part.parquet",
        "manifests/dataset-manifest.json",
        "manifests/SHA256SUMS.txt",
    ):
        with pytest.raises(ValidationError):
            validate(
                "file-integrity-v2.0.0",
                [{"path": path, "sha256": "a" * 64, "bytes": 1}],
            )


def test_provenance_seed_is_lossless_decimal_string() -> None:
    provenance = {
        "scenario_run_id": "run",
        "scenario_template_version": "v1",
        "generator_controller_version": "v1",
        "derived_seed": str(2**128 - 1),
        "configuration_hash": "a" * 64,
        "execution_authorization": "approved-local",
        "capture_source": "synthetic",
        "capture_start": "2026-01-01T00:00:00.000000Z",
        "capture_end": "2026-01-01T00:01:00.000000Z",
        "reviewer": "reviewer",
        "parent_lineage": [],
    }
    validate("provenance-v2.0.0", provenance)
    with pytest.raises(ValidationError):
        validate("provenance-v2.0.0", {**provenance, "derived_seed": 2**128 - 1})


def test_hard_negative_schema_fields_remain_restricted() -> None:
    assert "truth_class" not in record()
    audit = {
        "audit_name": "source_coverage",
        "status": "BLOCKED",
        "evidence": {},
        "blocker": "collector absent",
    }
    validate("audit-result-v2.0.0", audit)


def test_final_build_requires_frozen_feature_spec() -> None:
    metadata = {
        "feature_schema_version": "feature-spec-v2.0.0",
        "namespace": "security-telemetry-v2",
        "semantic_version": "2.0.0",
        "lifecycle_state": "DRAFT",
        "specification_hash": "a" * 64,
        "test_independent": True,
    }
    with pytest.raises(ValueError):
        validate_feature_spec_for_final_build(metadata)
    metadata["lifecycle_state"] = "FROZEN"
    validate_feature_spec_for_final_build(metadata)
