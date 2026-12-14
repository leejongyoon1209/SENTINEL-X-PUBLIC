"""Versioned JSON Schema loading and validation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

from jsonschema import Draft202012Validator, FormatChecker

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"


def load_schema(name: str) -> dict[str, Any]:
    path = (SCHEMA_DIR / f"{name}.schema.json").resolve()
    if SCHEMA_DIR.resolve() not in path.parents:
        raise ValueError("schema path escapes bundle")
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def validate(name: str, instance: Any) -> None:
    schema = load_schema(name)
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(instance)


def validate_all_schemas() -> None:
    for path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        Draft202012Validator.check_schema(json.loads(path.read_text(encoding="utf-8")))


def validate_feature_spec_for_final_build(instance: dict[str, Any]) -> None:
    """Require a frozen, TEST-independent feature contract before a final build."""
    validate("feature-spec-metadata-v2.0.0", instance)
    if instance["lifecycle_state"] != "FROZEN":
        raise ValueError("final Dataset v2 build requires a FROZEN feature specification")
