"""Opt-in v2 native sidecar transport; never activates a runtime or issues authority.

Legacy schemas stay unchanged. V2 gives native sequence a finite larger domain
in an explicitly different sidecar version, not in canonical telemetry. Original
native bytes are retained. A seal/export is structural evidence, not coverage,
Source retirement, durable custody or Kafka commit/finality.
"""
from __future__ import annotations

import importlib
import os
from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from .canonical import canonical_bytes, canonical_sha256, format_utc, parse_utc
from .journal_segments import (
    SegmentLimits,
    SegmentSummary,
    SegmentWriter,
    decode,
    no_links,
    sha,
    verify_segments,
)
from .sealed import require

VERSION = 'f1-native-segment-export-v2'
VERSIONS = {'f1-b1-producer-journal-v1': 'f1-b1-producer-journal-v2',
            'f1-b1-source-observation-v1': 'f1-b1-source-observation-v2',
            'f1-b2-delivery-ledger-v1': 'f1-b2-delivery-ledger-v2'}


@dataclass(frozen=True)
class NativeSpec:
    role: str
    native_version: int
    run_id: str
    native_scope_sha256: str
    dataset_scope_sha256: str
    schema_bundle_sha256: str
    incarnation_sha256: str
    stream_id: str

    def segment_binding(self) -> dict[str, str]:
        return {'role': self.role, 'scope_sha256': self.dataset_scope_sha256,
                'incarnation_sha256': self.incarnation_sha256, 'stream_id': self.stream_id}


def row_schema(role: str, version: int) -> dict[str, Any]:
    require(role in {'PRODUCER', 'COLLECTOR'} and type(version) is int and version in {1, 2},
            'NATIVE_FORMAT_SELECTION')
    module = importlib.import_module('b1_producer' if role == 'PRODUCER' else 'b2_collector')
    schema = (module.interval_schema() if role == 'PRODUCER' else module.schema())
    schema = deepcopy(schema['properties']['journal' if role == 'PRODUCER' else 'ledger']['items'])

    def versioned(value: Any) -> None:
        if isinstance(value, dict):
            if value.get('const') in VERSIONS:
                value['const'] = VERSIONS[value['const']]
            props = value.get('properties', {})
            if 'sequence' in props:
                props['sequence']['maximum'] = 262144
            if 'delivery_sequence' in props:
                props['delivery_sequence']['maximum'] = 65536
            for child in value.values():
                versioned(child)
        elif isinstance(value, list):
            for child in value:
                versioned(child)
    if version == 2:
        versioned(schema)
    return schema


class NativeChecker:
    """Bounded native transport relations, NOT the full P1/P2 semantic proof."""
    def __init__(self, spec: NativeSpec) -> None:
        self.spec = spec
        self.schema = Draft202012Validator(row_schema(spec.role, spec.native_version))
        self.count = 0
        self.last_at: datetime | None = None
        self.fenced = False
        self.ledger: str | None = None
        self.records: list[dict[str, Any]] = []

    def __call__(self, row: dict[str, Any]) -> bool:
        require(self.schema.is_valid(row), 'NATIVE_ROW_SCHEMA')
        require(row['sequence'] == self.count + 1, 'NATIVE_SEQUENCE_GAP')
        require(row['scope_sha256'] == self.spec.native_scope_sha256, 'NATIVE_SCOPE_BINDING')
        at = parse_utc(row['at'])
        require(self.last_at is None or self.last_at <= at, 'NATIVE_TIME_REVERSED')
        if self.spec.role == 'PRODUCER':
            require(row['run_id'] == self.spec.run_id, 'NATIVE_RUN_BINDING')
            require(not self.fenced, 'NATIVE_WORK_AFTER_FENCE')
            self.fenced = row['kind'] == 'FENCE'
        else:
            require(row['collection_run_id'] == self.spec.run_id
                    and row['schema_bundle_sha256'] == self.spec.schema_bundle_sha256,
                    'NATIVE_RUN_OR_SCHEMA_BINDING')
            if self.count == 0:
                require(row['phase'] == 'ENROLLED', 'NATIVE_ENROLLMENT_MISSING')
                self.ledger = row['ledger_id']
            else:
                require(row['phase'] != 'ENROLLED', 'NATIVE_DUPLICATE_ENROLLMENT')
            require(row['ledger_id'] == self.ledger, 'NATIVE_LEDGER_INCARNATION')
        self.last_at = at
        self.count += 1
        self.records.append(deepcopy(row))
        return True


class NativeSegmentExport:
    """Offline sink for serialized Java rows. All roots/exports are CreateNew.

    Native sequence continues across rotation. Neither checkpoints nor exports
    append an invented native FENCE/REVOKED/commit. An empty later checkpoint can
    reference the same immutable prefix; its source observation needs new,
    independently authenticated custody and cannot infer OBSERVED_EMPTY.
    """
    def __init__(self, root: Path, spec: NativeSpec, limits: SegmentLimits,
                 started_at: datetime) -> None:
        no_links(root)
        self.checker = NativeChecker(spec)
        self.spec, self.limits, self.root = spec, limits, root
        self.failed = False
        self.exports = self.metadata_bytes = 0
        root.mkdir(exist_ok=False)
        (root / 'exports').mkdir()
        self.writer = SegmentWriter(root / 'segments', spec.segment_binding(), limits, started_at)
        self.spec_raw = canonical_bytes({'version': VERSION, 'spec': asdict(spec),
                                         'limits': asdict(limits)})
        with (root / 'native-spec.json').open('xb') as stream:
            stream.write(self.spec_raw); stream.flush(); os.fsync(stream.fileno())

    def append(self, raw: bytes, persisted_at: datetime) -> None:
        require(not self.failed, 'NATIVE_EXPORT_FAILED')
        try:
            require(len(raw) <= 8192, 'NATIVE_RECORD_BYTES')
            value = decode(raw)
            self.checker(value)
            require(parse_utc(value['at']) <= persisted_at, 'NATIVE_PERSISTED_BEFORE_GENERATED')
            self.writer.append(raw, persisted_at)
        except BaseException:
            self.failed = True
            raise

    def checkpoint(self, at: datetime, *, final: bool = False) -> tuple[str, str]:
        require(not self.failed and not self.writer.final, 'NATIVE_EXPORT_FAILED')
        try:
            require(self.exports < 2048, 'NATIVE_EXPORT_RETENTION_OVERFLOW')
            require(self.writer.index > 0 or bool(self.writer.rows) or final,
                    'NATIVE_EMPTY_INITIAL_CUT')
            if self.writer.rows or self.writer.index == 0:
                head = self.writer.finish(at) if final else self.writer.checkpoint(at)
            else:
                require(not final, 'NATIVE_FINAL_REQUIRES_RECORD_OR_NEW_STREAM')
                head = self.writer.previous
                require(at >= self.writer.last_at, 'NATIVE_CUT_TIME_REVERSED')
                self.writer.last_at = at
            value = {'version': VERSION, 'spec_sha256': sha(self.spec_raw), 'head': head,
                     'segments': self.writer.index, 'records': self.checker.count,
                     'exported_at': format_utc(at), 'final': final,
                     'coverage': 'UNKNOWN', 'source_closed_drained': 'NOT_PROVEN',
                     'kafka_commit': 'NOT_PROVEN'}
            raw = canonical_bytes(value)
            require(self.metadata_bytes + len(raw) <= 2 * 1024 * 1024,
                    'NATIVE_EXPORT_RETENTION_OVERFLOW')
            name = f'cut-{self.exports:04d}.json'
            with (self.root / 'exports' / name).open('xb') as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            self.exports += 1
            self.metadata_bytes += len(raw)
            return name, sha(raw)
        except BaseException:
            self.failed = True
            raise


@dataclass(frozen=True)
class VerifiedNativeExport:
    spec: NativeSpec
    summary: SegmentSummary
    manifest_sha256: str
    records: tuple[dict[str, Any], ...]
    raw_hashes: tuple[str, ...]
    exported_at: datetime


@dataclass(frozen=True)
class NativeExportRef:
    root: Path
    name: str
    sha256: str
    spec: NativeSpec
    limits: SegmentLimits


def verify_native_export(root: Path, name: str, expected_sha256: str,
                         expected_spec: NativeSpec, limits: SegmentLimits) -> VerifiedNativeExport:
    """expected SHA/spec come from independent custody, never from this root."""
    import re
    require(re.fullmatch(r'cut-\d{4}\.json', name) is not None, 'NATIVE_EXPORT_NAME')
    no_links(root / 'exports' / name)
    with (root / 'exports' / name).open('rb') as stream:
        raw = stream.read(8193)
    require(len(raw) <= 8192 and sha(raw) == expected_sha256, 'NATIVE_EXPORT_PIN')
    manifest = decode(raw)
    require(set(manifest) == {'version', 'spec_sha256', 'head', 'segments', 'records',
                             'exported_at', 'final', 'coverage', 'source_closed_drained',
                             'kafka_commit'} and manifest['version'] == VERSION
            and manifest['coverage'] == 'UNKNOWN'
            and manifest['source_closed_drained'] == manifest['kafka_commit'] == 'NOT_PROVEN',
            'NATIVE_EXPORT_SCHEMA')
    no_links(root / 'native-spec.json')
    with (root / 'native-spec.json').open('rb') as stream:
        spec_raw = stream.read(8193)
    require(len(spec_raw) <= 8192 and sha(spec_raw) == manifest['spec_sha256']
            and decode(spec_raw) == {'version': VERSION, 'spec': asdict(expected_spec),
                                     'limits': asdict(limits)}, 'NATIVE_EXPORT_SPEC')
    checker = NativeChecker(expected_spec)
    summary = verify_segments(root / 'segments', expected_spec.segment_binding(), limits,
                              manifest['head'], native_validator=checker,
                              prefix_segments=manifest['segments'])
    require(summary.records == manifest['records'] and summary.final == manifest['final']
            and summary.sealed_at <= parse_utc(manifest['exported_at']), 'NATIVE_EXPORT_BINDING')
    return VerifiedNativeExport(expected_spec, summary, sha(raw), tuple(checker.records),
                                summary.record_hashes, parse_utc(manifest['exported_at']))


def legacy_projection_rows(export: VerifiedNativeExport) -> tuple[tuple[dict[str, Any], ...], str]:
    """Explicit DERIVED bounded v1 view; never rewrites native bytes/sequence.

    >4096 cannot be fed to old validators. No rebasing/subsetting or fabricated
    FENCE/enrollment is used to disguise a long stream as a legacy complete cut.
    A separately defined bounded P1/P2 cut projection is required for that case.
    """
    require(len(export.records) <= 4096, 'NATIVE_BOUNDED_P1_P2_CUT_REQUIRED')
    rows = deepcopy(export.records)
    reverse = {v: k for k, v in VERSIONS.items()}
    mapping = []
    for row, original_hash in zip(rows, export.raw_hashes, strict=True):
        if export.spec.native_version == 2:
            require(row['schema_version'] in reverse, 'NATIVE_PROJECTION_VERSION')
            row['schema_version'] = reverse[row['schema_version']]
        mapping.append({'native_raw_sha256': original_hash,
                        'native_sequence': row['sequence'],
                        'derived_row_sha256': canonical_sha256(row)})
    return rows, canonical_sha256(mapping)
