"""Read-only admission of the existing native collector SEALED export format.

Pins must come from the caller's independent acquisition inventory. Matching local
hashes proves consistency, not broker completeness, custody or source authenticity.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, cast
from uuid import UUID

from .canonical import canonical_sha256, parse_utc
from .constants import PRIMARY_TELEMETRY_SOURCES
from .integrity import hash_file
from .telemetry import (
    CanonicalTelemetryEvent,
    _schema_validator,
    canonical_event_sort_key,
    read_canonical_event,
)

TOPICS = {
    source: f"sentinel.telemetry.v2.{source.lower().replace('_', '-')}"
    for source in PRIMARY_TELEMETRY_SOURCES
}
PURPOSES = {"source", "actor", "account", "instance"}


class AssemblyError(ValueError):
    """Stable, privacy-safe diagnostic; never include source payloads in errors."""


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, code: str) -> None:
    if not condition:
        raise AssemblyError(code)


def pinned_file(path: Path, pin: str) -> bytes:
    require(bool(re.fullmatch(r"[0-9a-f]{64}", pin)), "INVALID_SHA256_PIN")
    require(path.is_file() and not path.is_symlink(), "MISSING_OR_UNSAFE_FILE")
    raw = path.read_bytes()
    require(digest(raw) == pin, "CONTENT_HASH_MISMATCH")
    return raw


def object_json(raw: bytes) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            require(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result

    value = json.loads(raw, object_pairs_hook=pairs)
    require(isinstance(value, dict), "EXPECTED_JSON_OBJECT")
    return cast(dict[str, Any], value)


def safe_file(root: Path, relative: str) -> Path:
    path = PurePosixPath(relative)
    require(
        bool(relative)
        and "\\" not in relative
        and ":" not in relative
        and not path.is_absolute()
        and all(p not in {".", ".."} for p in path.parts)
        and path.as_posix() == relative,
        "UNSAFE_INPUT_PATH",
    )
    candidate = root.joinpath(*path.parts)
    require(root.resolve() in candidate.resolve().parents, "UNSAFE_INPUT_PATH")
    require(not any(p.is_symlink() for p in (candidate, *candidate.parents)), "UNSAFE_INPUT_PATH")
    require(candidate.is_file(), "MISSING_INPUT_FILE")
    return candidate


@dataclass(frozen=True)
class IntakeBindings:
    collection_run_id: str
    tenant_scope: str
    schema_bundle_sha256: str
    manifest_sha256: str
    checksum_set_sha256: str
    pseudonym_epochs: dict[str, dict[str, str]]


@dataclass(frozen=True)
class SealedIntake:
    events: tuple[CanonicalTelemetryEvent, ...]
    manifest: dict[str, Any]
    bindings: IntakeBindings
    duplicate_arrivals: int
    lineage: tuple[dict[str, Any], ...]
    root: Path
    schema_dir: Path
    service_events: tuple[CanonicalTelemetryEvent, ...] = ()


def telemetry_schema_hash(schema_dir: Path) -> str:
    """Existing eight-file pilot bundle definition, using Dataset integrity primitives."""
    names = [
        "canonical-telemetry-envelope-v2.0.0.schema.json",
        "telemetry-source-common-v2.0.0.schema.json",
    ]
    names += [
        f"telemetry-{s.lower().replace('_', '-')}-source-v2.0.0.schema.json"
        for s in PRIMARY_TELEMETRY_SOURCES
    ]
    return canonical_sha256(
        [{"path": n, **hash_file(safe_file(schema_dir, n))} for n in sorted(names)]
    )


def read_sealed(root: Path, schema_dir: Path, bindings: IntakeBindings) -> SealedIntake:
    """Verify inventories before exposing any canonical event to assembly.

    Uses native manifest/files, SHA256SUMS, run.json and per-record sidecars,
    matching DurableCollectionStore.seal and existing F1/pilot intake conventions.
    This deliberately rejects quarantine/conflicts rather than salvaging a run.
    """
    require(not root.is_symlink() and root.is_dir(), "UNSAFE_INPUT_ROOT")
    require(
        telemetry_schema_hash(schema_dir) == bindings.schema_bundle_sha256,
        "LOCAL_SCHEMA_BUNDLE_MISMATCH",
    )
    require(str(UUID(bindings.collection_run_id)) == bindings.collection_run_id, "RUN_IDENTITY")
    require(str(UUID(bindings.tenant_scope)) == bindings.tenant_scope, "TENANT_IDENTITY")
    manifest = object_json(pinned_file(root / "manifest.json", bindings.manifest_sha256))
    sums = pinned_file(root / "SHA256SUMS.txt", bindings.checksum_set_sha256)
    require(set(bindings.pseudonym_epochs) == PURPOSES, "EPOCH_BINDING")
    for epoch in bindings.pseudonym_epochs.values():
        require(
            set(epoch) == {"key_version", "key_epoch"}
            and all(isinstance(v, str) and bool(v) for v in epoch.values()),
            "EPOCH_BINDING",
        )
    declared: dict[str, str] = {}
    for line in sums.decode("utf-8").splitlines():
        parts = line.split("  ")
        require(len(parts) == 2, "MALFORMED_CHECKSUM_INVENTORY")
        sha, relative = parts
        require(
            relative != "SHA256SUMS.txt" and relative not in declared, "DUPLICATE_CHECKSUM_PATH"
        )
        pinned_file(safe_file(root, relative), sha)
        declared[relative] = sha
    actual: set[str] = set()
    for path in root.rglob("*"):
        require(not path.is_symlink(), "UNSAFE_INPUT_PATH")
        if path.is_file() and path != root / "SHA256SUMS.txt":
            actual.add(path.relative_to(root).as_posix())
    require(
        set(declared) == actual and {"manifest.json", "run.json"} <= actual,
        "INCOMPLETE_SEALED_INVENTORY",
    )
    native_files: dict[str, str] = {}
    for item in manifest["files"]:
        name = item["path"]
        require(name not in native_files and name in declared, "MANIFEST_INVENTORY")
        require(
            item["sha256"] == declared[name]
            and item["bytes"] == safe_file(root, name).stat().st_size,
            "MANIFEST_INVENTORY",
        )
        native_files[name] = item["sha256"]
    require(set(native_files) == actual - {"manifest.json"}, "MANIFEST_INVENTORY")
    run = object_json((root / "run.json").read_bytes())
    for document in (manifest, run):
        require(document["collection_run_id"] == bindings.collection_run_id, "RUN_BINDING")
        require(document["schema_bundle_sha256"] == bindings.schema_bundle_sha256, "SCHEMA_BINDING")
        require(document["pseudonym_epochs"] == bindings.pseudonym_epochs, "EPOCH_BINDING")
        require(sorted(document["source_topics"]) == sorted(TOPICS.values()), "SOURCE_SCOPE")
        for key in (
            "accepted_count",
            "duplicate_count",
            "conflict_count",
            "quarantined_count",
            "collector_revision",
            "started_at",
        ):
            require(document[key] == manifest[key], "RUN_MANIFEST_CONFLICT")
        require(
            all(
                type(document[k]) is int and document[k] >= 0
                for k in (
                    "accepted_count",
                    "duplicate_count",
                    "conflict_count",
                    "quarantined_count",
                )
            ),
            "INVALID_RUN_COUNTS",
        )
    require(manifest["run_state"] == "SEALED" and run["status"] == "SEALED", "INPUT_NOT_SEALED")
    require(
        manifest["canonical_schema_version"] == "2.0.0"
        and manifest["source_schema_version"] == "2.0.0"
        and run["schema_bundle_version"] == "security-telemetry-schema-v2.0.0",
        "SCHEMA_BINDING",
    )
    require(
        manifest["conflict_count"] == 0 and manifest["quarantined_count"] == 0,
        "INPUT_CONFLICT_OR_QUARANTINE",
    )
    require(
        not any(
            name.startswith((".staging/", "staging/", "quarantine/"))
            or name.endswith((".partial", ".tmp"))
            for name in native_files
        ),
        "UNRESOLVED_INPUT_ARTIFACT",
    )
    unique: dict[tuple[str, str], CanonicalTelemetryEvent] = {}
    lineage: list[dict[str, Any]] = []
    duplicates = 0
    for relative in sorted(native_files):
        if not relative.startswith("canonical/") or not relative.endswith(".jsonl"):
            continue
        path = safe_file(root, relative)
        sidecar = path.with_suffix(".sha256")
        require(
            sidecar.read_bytes() == f"{declared[relative]}  {path.name}\n".encode(),
            "CANONICAL_SIDECAR",
        )
        event = read_canonical_event(path, schema_dir)
        require(event.event_id == str(UUID(event.event_id)), "CANONICAL_EVENT_UUID")
        document = object_json(path.read_bytes())
        original = {
            key: document[key]
            for key in (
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
        original["payload"] = document["source_payload"]
        source_schema_name = f"telemetry-{event.telemetry_source.lower().replace('_', '-')}-source-v2.0.0.schema.json"
        _schema_validator(schema_dir, source_schema_name).validate(original)
        # Java hashes the entire original source observation, NOT payload alone.
        require(canonical_sha256(original) == event.source_payload_sha256, "SOURCE_PAYLOAD_HASH")
        require(event.collection_run_id == bindings.collection_run_id, "RUN_BINDING")
        separate_service = (
            event.telemetry_source == "SYSTEM_RESOURCE" and event.correlation["tenant_id"] is None
        )
        require(
            event.correlation["tenant_id"] == bindings.tenant_scope or separate_service,
            "TENANT_BINDING",
        )
        for purpose, context in document["pseudonym_contexts"].items():
            require(
                context is None or context == bindings.pseudonym_epochs[purpose], "EPOCH_BINDING"
            )
        transport = document["provenance"]
        require(
            transport["topic"] in {None, TOPICS[event.telemetry_source]}, "SOURCE_TOPIC_BINDING"
        )
        require(
            (transport["topic"] is None)
            == (transport["offset"] is None)
            == (transport["partition"] is None),
            "TRANSPORT_BINDING",
        )
        require(event.ingest_time >= parse_utc(manifest["started_at"]), "INGEST_BEFORE_RUN")
        identity = (event.telemetry_source, event.event_id)
        old = unique.get(identity)
        if old is not None:
            require(
                old.source_payload_sha256 == event.source_payload_sha256, "CONFLICTING_DUPLICATE"
            )
            duplicates += 1
        if old is None or event.ingest_time < old.ingest_time:
            unique[identity] = event
        lineage.append(
            {
                "telemetry_source": event.telemetry_source,
                "event_id": event.event_id,
                "path": relative,
                "sha256": declared[relative],
                "source_payload_sha256": event.source_payload_sha256,
                "ingest_time": document["ingest_time"],
                "provenance": transport,
            }
        )
    require(len(unique) == manifest["accepted_count"], "ACCEPTED_COUNT_MISMATCH")
    registry: dict[tuple[str, str], dict[str, Any]] = {}
    fields = {
        "telemetry_source",
        "event_id",
        "source_payload_sha256",
        "relative_path",
        "file_sha256",
        "first_ingest_time",
        "duplicate_count",
        "conflict",
        "entry_sha256",
    }
    for name in sorted(native_files):
        if not name.startswith("registry/") or not name.endswith(".json"):
            continue
        entry = object_json(safe_file(root, name).read_bytes())
        require(set(entry) == fields, "REGISTRY_FIELDS")
        material = {key: value for key, value in entry.items() if key != "entry_sha256"}
        require(canonical_sha256(material) == entry["entry_sha256"], "REGISTRY_HASH")
        registry_key = (entry["telemetry_source"], entry["event_id"])
        require(registry_key not in registry and registry_key in unique, "REGISTRY_IDENTITY")
        require(
            not entry["conflict"]
            and type(entry["duplicate_count"]) is int
            and entry["duplicate_count"] >= 0,
            "REGISTRY_CONFLICT",
        )
        require(
            entry["source_payload_sha256"] == unique[registry_key].source_payload_sha256
            and entry["first_ingest_time"]
            == min(
                row["ingest_time"]
                for row in lineage
                if (row["telemetry_source"], row["event_id"]) == registry_key
            )
            and any(
                row["path"] == entry["relative_path"] and row["sha256"] == entry["file_sha256"]
                for row in lineage
                if (row["telemetry_source"], row["event_id"]) == registry_key
            ),
            "REGISTRY_CANONICAL_BINDING",
        )
        registry[registry_key] = entry
    require(set(registry) == set(unique), "MISSING_REGISTRY_EVIDENCE")
    require(
        sum(e["duplicate_count"] for e in registry.values()) == manifest["duplicate_count"],
        "REGISTRY_DUPLICATE_COUNT",
    )
    for name, sha in declared.items():
        pinned_file(safe_file(root, name), sha)
    return SealedIntake(
        tuple(
            sorted(
                (e for e in unique.values() if e.correlation["tenant_id"] is not None),
                key=canonical_event_sort_key,
            )
        ),
        manifest,
        bindings,
        duplicates + manifest["duplicate_count"],
        tuple(lineage),
        root.resolve(),
        schema_dir.resolve(),
        tuple(
            sorted(
                (e for e in unique.values() if e.correlation["tenant_id"] is None),
                key=canonical_event_sort_key,
            )
        ),
    )
