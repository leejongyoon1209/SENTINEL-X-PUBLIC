"""Byte integrity, bundle hashes, and the exact logical Dataset v2 fingerprint."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .canonical import canonical_sha256
from .constants import DATASET_NAME, DATASET_PROTOCOL_VERSION, ROOT_SEED

SELF_EXCLUDED = frozenset({"manifests/dataset-manifest.json", "manifests/SHA256SUMS.txt"})
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def hash_file(path: Path) -> dict[str, str | int]:
    data = path.read_bytes()
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


def integrity_records(root: Path) -> list[dict[str, str | int]]:
    root = root.resolve()
    records: list[dict[str, str | int]] = []
    for path in root.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"symbolic links are forbidden in integrity input: {path}")
        if not path.is_file():
            continue
        resolved = path.resolve()
        try:
            relative = resolved.relative_to(root).as_posix()
        except ValueError as error:
            raise ValueError(f"integrity path escapes root: {path}") from error
        if relative in SELF_EXCLUDED:
            continue
        records.append({"path": relative, **hash_file(path)})
    return sorted(records, key=lambda row: str(row["path"]))


def bundle_hash(root: Path) -> str:
    return canonical_sha256(integrity_records(root))


def logical_fingerprint(
    *,
    generation_or_capture_config_hash: str,
    parent_lineage: list[str],
    raw_source_manifest_hashes: dict[str, str],
    representation_spec_hash: str,
    schema_bundle_hash: str,
    source_revision_hash: str,
    split_manifest_hash: str,
    feature_spec_hash: str,
    freeze_timestamp: str | None = None,
) -> str:
    del freeze_timestamp
    hash_values = {
        "generation_or_capture_config_hash": generation_or_capture_config_hash,
        "representation_spec_hash": representation_spec_hash,
        "schema_bundle_hash": schema_bundle_hash,
        "source_revision_hash": source_revision_hash,
        "split_manifest_hash": split_manifest_hash,
        "feature_spec_hash": feature_spec_hash,
        **{
            f"raw_source_manifest_hashes[{key!r}]": value
            for key, value in raw_source_manifest_hashes.items()
        },
        **{f"parent_lineage[{index}]": value for index, value in enumerate(parent_lineage)},
    }
    for name, value in hash_values.items():
        if not SHA256_PATTERN.fullmatch(value):
            raise ValueError(f"{name} must be a lowercase SHA-256")
    if len(parent_lineage) != len(set(parent_lineage)):
        raise ValueError("parent_lineage must not contain duplicate fingerprints")
    for source_name in raw_source_manifest_hashes:
        if (
            not source_name
            or "/" in source_name
            or "\\" in source_name
            or ":" in source_name
            or source_name in {".", ".."}
        ):
            raise ValueError("raw source manifest keys must be logical names, not paths")
    material: dict[str, Any] = {
        "dataset_name": DATASET_NAME,
        "dataset_protocol_version": DATASET_PROTOCOL_VERSION,
        "generation_or_capture_config_hash": generation_or_capture_config_hash,
        "parent_lineage": parent_lineage,
        "raw_source_manifest_hashes": raw_source_manifest_hashes,
        "representation_spec_hash": representation_spec_hash,
        "root_seed": ROOT_SEED,
        "schema_bundle_hash": schema_bundle_hash,
        "source_revision_hash": source_revision_hash,
        "split_manifest_hash": split_manifest_hash,
        "feature_spec_hash": feature_spec_hash,
    }
    return canonical_sha256(material)
