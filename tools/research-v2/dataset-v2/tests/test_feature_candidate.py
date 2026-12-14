"""Offline proposal checks, not implementation or approval of feature reducers."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from sentinel_dataset_v2.constants import PRIMARY_TELEMETRY_SOURCES
from sentinel_dataset_v2.schemas import validate, validate_feature_spec_for_final_build

PACKAGE = Path(__file__).resolve().parents[1]
SCHEMAS = PACKAGE.parents[2] / "packages/event-schemas/schemas"
CANDIDATE = PACKAGE / "config/feature-spec-v2.0.1.yaml"
SPEC: dict[str, Any] = json.loads(CANDIDATE.read_bytes())  # JSON is a YAML 1.2 subset.


def field_exists(schema: dict[str, Any], node: dict[str, Any], parts: list[str]) -> bool:
    if not parts:
        return True
    if "$ref" in node:
        filename, pointer = node["$ref"].split("#", 1)
        target = json.loads((SCHEMAS / filename).read_bytes()) if filename else schema
        resolved = target
        for key in pointer.removeprefix("/").split("/"):
            resolved = resolved[key]
        return field_exists(target, resolved, parts)
    if "anyOf" in node:
        return any(field_exists(schema, branch, parts) for branch in node["anyOf"])
    child = node.get("properties", {}).get(parts[0])
    return child is not None and field_exists(schema, child, parts[1:])


@pytest.mark.parametrize("feature", SPEC["features"], ids=lambda f: str(f["id"]))
def test_feature_fields_exist_in_original_source_schema(feature: dict[str, Any]) -> None:
    filename = f"telemetry-{feature['source'].lower().replace('_', '-')}-source-v2.0.0.schema.json"
    schema = json.loads((SCHEMAS / filename).read_bytes())
    for field in feature["fields"]:
        assert field_exists(schema, schema, field.split(".")), (feature["id"], field)
    assert feature["views"] == "business_views" or feature["views"] == ["SERVICE"]
    for key in ("meaning", "expression", "unit", "quality", "implementation", "families"):
        assert feature[key]
    assert feature["numeric_profile"] in SPEC["numeric_profiles"]


def test_candidate_pin_and_existing_metadata_schema() -> None:
    metadata = json.loads((PACKAGE / "config/feature-spec-v2.0.1.metadata.json").read_bytes())
    validate("feature-spec-metadata-v2.0.0", metadata)
    assert metadata["specification_hash"] == hashlib.sha256(CANDIDATE.read_bytes()).hexdigest()
    assert SPEC["status"] == metadata["lifecycle_state"] == "DRAFT"
    assert SPEC["approval"] == "NOT_APPROVED"
    assert SPEC["feature_schema_version"] == metadata["feature_schema_version"]
    with pytest.raises(ValueError, match="FROZEN feature specification"):
        validate_feature_spec_for_final_build(metadata)


def test_six_source_unique_order_and_complete_inherited_definitions() -> None:
    features = SPEC["features"]
    assert len(features) == 24
    assert {f["source"] for f in features} == set(PRIMARY_TELEMETRY_SOURCES)
    assert [f["position"] for f in features] == list(range(24))
    assert len({f["id"] for f in features}) == 24
    for feature in features:
        profile = SPEC["numeric_profiles"][feature["numeric_profile"]]
        assert set(profile) == {"dtype", "bounds", "clipping"}
        assert profile["dtype"] == "float64"
    for key in (
        "feature_semantic_version",
        "identity",
        "numeric",
        "privacy",
        "categorical",
        "coverage",
        "missingness",
        "zero",
        "causality",
        "processor_revision",
        "ablation",
    ):
        assert SPEC["common"][key]


def test_time_and_resource_policy_do_not_relax_frozen_contract() -> None:
    common = SPEC["common"]
    assert common["slot_seconds"] == 60
    assert "[D-3600,D)" in common["context"] and "ingest_time <= D" in common["context"]
    assert "[D,D+60)" in common["target"] and "ingest_time <= D+180" in common["target"]
    assert SPEC["resource_policy"]["original_cadence_seconds"] == 10
    assert "exactly six" in SPEC["resource_policy"]["complete_support"]
    assert "null" in SPEC["resource_policy"]["partial"]
    assert "never OBSERVED_EMPTY" in common["zero"]


def test_unavailable_fields_and_no_truth_predictor_are_explicit() -> None:
    feature = next(f for f in SPEC["features"] if f["id"] == "APPLICATION.completed_records_sum")
    assert feature["implementation"].startswith("BLOCKED_SOURCE_FIELD")
    resource = next(
        f for f in SPEC["features"] if f["id"] == "SYSTEM_RESOURCE.active_requests_mean"
    )
    assert resource["implementation"].startswith("BLOCKED_SOURCE_FIELD")
    routes = next(f for f in SPEC["features"] if f["id"] == "HTTP_REQUEST.distinct_routes")
    assert "/_unavailable" in routes["expression"]
    assert any("rows_returned" in item and "null" in item for item in SPEC["deferred"])
    forbidden = {"truth_class", "attack_family", "episode_id", "assigned_intent", "rule_match"}
    assert all(
        not forbidden.intersection(field.split("."))
        for feature in SPEC["features"]
        for field in feature["fields"]
    )
    assert field_exists({}, {"properties": {"x": {"type": "integer"}}}, ["x"])
    assert not field_exists({}, {"properties": {}}, ["invented_rows_returned_count"])
