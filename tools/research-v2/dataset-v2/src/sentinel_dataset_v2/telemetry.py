"""Read-only boundary for collector-produced canonical telemetry envelopes."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, cast

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from .canonical import canonical_bytes, parse_utc

CANONICAL_SCHEMA_NAME = "sentinel.telemetry.canonical-event"
CANONICAL_SCHEMA_VERSION = "2.0.0"
SOURCE_ORDER = {
    "AUTH": 0,
    "HTTP_REQUEST": 1,
    "HTTP_RESPONSE": 2,
    "APPLICATION": 3,
    "DATABASE": 4,
    "SYSTEM_RESOURCE": 5,
}


@dataclass(frozen=True)
class CanonicalTelemetryEvent:
    collection_run_id: str
    telemetry_source: str
    event_id: str
    event_time: datetime
    ingest_time: datetime
    availability: str
    correlation: dict[str, Any]
    source_payload: dict[str, Any]
    source_payload_sha256: str


def _schema_validator(
    schema_dir: Path, schema_name: str = "canonical-telemetry-envelope-v2.0.0.schema.json",
) -> Draft202012Validator:
    schemas: list[dict[str, Any]] = []
    for path in sorted(schema_dir.glob("telemetry-*-v2.0.0.schema.json")):
        schemas.append(cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8"))))
    canonical_path = schema_dir / "canonical-telemetry-envelope-v2.0.0.schema.json"
    canonical = cast(dict[str, Any], json.loads(canonical_path.read_text(encoding="utf-8")))
    schemas.append(canonical)
    for schema in schemas:
        Draft202012Validator.check_schema(schema)
    registry = Registry().with_resources(
        (cast(str, schema["$id"]), Resource.from_contents(schema)) for schema in schemas
    )
    selected = next(schema for schema in schemas if schema["$id"].endswith("/" + schema_name))
    return Draft202012Validator(selected, registry=registry, format_checker=FormatChecker())


def read_canonical_event(path: Path, schema_dir: Path) -> CanonicalTelemetryEvent:
    """Read one collector JSONL object without recanonicalizing source semantics."""

    raw = path.read_bytes()
    if not raw.endswith(b"\n") or raw[:-1].find(b"\n") >= 0:
        raise ValueError("canonical evidence file must contain exactly one JSON record")
    record = raw[:-1]
    document = cast(dict[str, Any], json.loads(record))
    if canonical_bytes(document) != record:
        raise ValueError("canonical evidence record is not JCS serialized")
    _schema_validator(schema_dir).validate(document)
    if document["canonical_schema_name"] != CANONICAL_SCHEMA_NAME:
        raise ValueError("unknown canonical schema name")
    if document["canonical_schema_version"] != CANONICAL_SCHEMA_VERSION:
        raise ValueError("unknown canonical schema version")
    return CanonicalTelemetryEvent(
        collection_run_id=cast(str, document["collection_run_id"]),
        telemetry_source=cast(str, document["telemetry_source"]),
        event_id=cast(str, document["event_id"]),
        event_time=parse_utc(cast(str, document["event_time"])),
        ingest_time=parse_utc(cast(str, document["ingest_time"])),
        availability=cast(str, document["availability"]),
        correlation=cast(dict[str, Any], document["correlation"]),
        source_payload=cast(dict[str, Any], document["source_payload"]),
        source_payload_sha256=cast(str, document["source_payload_sha256"]),
    )


def canonical_event_sort_key(event: CanonicalTelemetryEvent) -> tuple[datetime, int, str]:
    return (event.event_time, SOURCE_ORDER[event.telemetry_source], event.event_id)


def read_canonical_events(paths: list[Path], schema_dir: Path) -> list[CanonicalTelemetryEvent]:
    return sorted(
        (read_canonical_event(path, schema_dir) for path in paths),
        key=canonical_event_sort_key,
    )
