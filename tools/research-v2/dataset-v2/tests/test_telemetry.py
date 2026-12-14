import json
from copy import deepcopy
from pathlib import Path

import pytest
from jsonschema import ValidationError

from sentinel_dataset_v2.canonical import canonical_bytes
from sentinel_dataset_v2.telemetry import read_canonical_event, read_canonical_events

REPO_ROOT = Path(__file__).resolve().parents[4]
SCHEMA_DIR = REPO_ROOT / "packages" / "event-schemas" / "schemas"
EXAMPLE_DIR = REPO_ROOT / "packages" / "event-schemas" / "examples" / "telemetry-v2"


def envelope(source_file: str, ingest_time: str = "2026-09-01T10:00:01.000000Z") -> dict[str, object]:
    source = json.loads((EXAMPLE_DIR / source_file).read_text(encoding="utf-8"))
    return {
        "canonical_schema_name": "sentinel.telemetry.canonical-event",
        "canonical_schema_version": "2.0.0",
        "collection_run_id": "90000000-0000-4000-8000-000000000001",
        "source_schema_name": source["source_schema_name"],
        "source_schema_version": source["source_schema_version"],
        "telemetry_source": source["telemetry_source"],
        "event_id": source["event_id"],
        "event_time": source["event_time"],
        "ingest_time": ingest_time,
        "capture_point": source["capture_point"],
        "availability": source["availability"],
        "correlation": source["correlation"],
        "pseudonym_contexts": source["pseudonym_contexts"],
        "source_payload": source["payload"],
        "source_payload_sha256": "a" * 64,
        "provenance": {
            "topic": None,
            "partition": None,
            "offset": None,
            "collector_version": "telemetry-collector-v2.0.0",
        },
    }


def write_record(path: Path, value: dict[str, object]) -> None:
    path.write_bytes(canonical_bytes(value) + b"\n")


def test_reader_validates_and_exposes_only_canonical_values(tmp_path: Path) -> None:
    path = tmp_path / "auth.jsonl"
    write_record(path, envelope("auth.valid.json"))
    event = read_canonical_event(path, SCHEMA_DIR)
    assert event.telemetry_source == "AUTH"
    assert event.availability == "OBSERVED"
    assert event.event_time.isoformat() == "2026-09-01T10:00:00+00:00"
    assert event.correlation["service_id"] == "nexus-hr"


def test_reader_rejects_mismatch_unknown_version_and_multiple_records(tmp_path: Path) -> None:
    mismatch = envelope("auth.valid.json")
    mismatch["telemetry_source"] = "DATABASE"
    path = tmp_path / "mismatch.jsonl"
    write_record(path, mismatch)
    with pytest.raises(ValidationError):
        read_canonical_event(path, SCHEMA_DIR)

    unknown = envelope("auth.valid.json")
    unknown["canonical_schema_version"] = "9.9.9"
    write_record(path, unknown)
    with pytest.raises(ValidationError):
        read_canonical_event(path, SCHEMA_DIR)

    write_record(path, envelope("auth.valid.json"))
    path.write_text(path.read_text(encoding="utf-8") * 2, encoding="utf-8")
    with pytest.raises(ValueError, match="exactly one"):
        read_canonical_event(path, SCHEMA_DIR)

    path.write_text(json.dumps(envelope("auth.valid.json")) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="JCS"):
        read_canonical_event(path, SCHEMA_DIR)


def test_reader_order_is_event_time_then_frozen_source_order_then_event_id(tmp_path: Path) -> None:
    auth = envelope("auth.valid.json")
    database = envelope("database.valid.json")
    database["event_time"] = auth["event_time"]
    database["source_payload"] = deepcopy(database["source_payload"])
    first = tmp_path / "database.jsonl"
    second = tmp_path / "auth.jsonl"
    write_record(first, database)
    write_record(second, auth)
    events = read_canonical_events([first, second], SCHEMA_DIR)
    assert [event.telemetry_source for event in events] == ["AUTH", "DATABASE"]


def test_reader_does_not_manufacture_missing_values(tmp_path: Path) -> None:
    missing = envelope("auth.valid.json")
    del missing["correlation"]
    path = tmp_path / "missing.jsonl"
    write_record(path, missing)
    with pytest.raises(ValidationError):
        read_canonical_event(path, SCHEMA_DIR)
