"""Versioned native transport with real unchanged B1/B2 schemas; synthetic only."""
from __future__ import annotations

import importlib
import json
import os
from copy import deepcopy
from datetime import timedelta
from pathlib import Path

import pytest
from test_journal_coverage import PREFLIGHT

from sentinel_dataset_v2.canonical import canonical_bytes, parse_utc
from sentinel_dataset_v2.journal_segments import SegmentLimits
from sentinel_dataset_v2.native_segment_export import (
    VERSIONS,
    NativeSegmentExport,
    NativeSpec,
    legacy_projection_rows,
    verify_native_export,
)
from sentinel_dataset_v2.sealed import AssemblyError


@pytest.fixture(autouse=True)
def preflight(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(PREFLIGHT))


def fixture(role: str, version: int):
    module = importlib.import_module('b1_synthetic' if role == 'PRODUCER' else 'b2_synthetic')
    bundle = module.fixture()[0]
    rows = deepcopy(bundle['journal' if role == 'PRODUCER' else 'ledger'])
    if version == 2:
        for row in rows:
            row['schema_version'] = VERSIONS[row['schema_version']]
    p1 = importlib.import_module('p1_producer')
    scope = bundle['scope']
    spec = NativeSpec(role, version, scope['run_id'], p1.digest(scope), 'a' * 64,
                      scope['schema_bundle_sha256'], 'b' * 64, role.lower())
    return rows, spec


def written(tmp_path: Path, role='PRODUCER', version=2):
    rows, spec = fixture(role, version)
    limits = SegmentLimits(rows=3)
    start = parse_utc(rows[0]['at'])
    writer = NativeSegmentExport(tmp_path / 'native', spec, limits, start)
    raw = [canonical_bytes(row) + b'\n' for row in rows]
    for row, blob in zip(rows, raw, strict=True):
        writer.append(blob, parse_utc(row['at']))
    name, pin = writer.checkpoint(parse_utc(rows[-1]['at']) + timedelta(seconds=1))
    return writer, rows, raw, name, pin


@pytest.mark.parametrize('role', ['PRODUCER', 'COLLECTOR'])
@pytest.mark.parametrize('version', [1, 2])
def test_v1_v2_native_bytes_and_derived_sequence(tmp_path: Path, role: str, version: int) -> None:
    writer, rows, raw, name, pin = written(tmp_path, role, version)
    export = verify_native_export(writer.root, name, pin, writer.spec, writer.limits)
    from sentinel_dataset_v2.journal_segments import sha
    assert export.raw_hashes == tuple(sha(x) for x in raw)
    assert [x['sequence'] for x in export.records] == list(range(1, len(rows) + 1))
    projected, mapping = legacy_projection_rows(export)
    assert len(mapping) == 64 and projected == tuple(fixture(role, 1)[0])
    assert export.summary.segments > 1 and not export.summary.final
    manifest = json.loads((writer.root / 'exports' / name).read_bytes())
    assert manifest['coverage'] == 'UNKNOWN'
    assert manifest['source_closed_drained'] == manifest['kafka_commit'] == 'NOT_PROVEN'


def test_checkpoint_is_not_fence_and_future_tail_not_read(tmp_path: Path) -> None:
    rows, spec = fixture('PRODUCER', 2)
    writer = NativeSegmentExport(tmp_path / 'prefix', spec, SegmentLimits(rows=3), parse_utc(rows[0]['at']))
    for row in rows[:3]:
        writer.append(canonical_bytes(row), parse_utc(row['at']))
    at = parse_utc(rows[2]['at'])
    name, pin = writer.checkpoint(at)
    before = verify_native_export(writer.root, name, pin, spec, writer.limits)
    writer.append(canonical_bytes(rows[3]), parse_utc(rows[3]['at']))
    # The later open tail is deliberately malformed; it must not rewrite D.
    tail = writer.root / 'segments' / 'segment-0001.jsonl'
    tail.write_bytes(b'future damaged tail')
    after = verify_native_export(writer.root, name, pin, spec, writer.limits)
    assert before == after and after.summary.records == 3


def test_empty_later_cut_is_not_observed_empty(tmp_path: Path) -> None:
    writer, _, _, name, pin = written(tmp_path)
    first = verify_native_export(writer.root, name, pin, writer.spec, writer.limits)
    name2, pin2 = writer.checkpoint(first.summary.sealed_at + timedelta(seconds=60))
    second = verify_native_export(writer.root, name2, pin2, writer.spec, writer.limits)
    assert first.summary.head == second.summary.head and pin != pin2
    assert json.loads((writer.root / 'exports' / name2).read_bytes())['coverage'] == 'UNKNOWN'


@pytest.mark.parametrize('case', ['hash', 'missing', 'torn', 'wrong-scope', 'wrong-incarnation',
                                  'native-sequence', 'duplicate', 'after-fence', 'time'])
def test_native_fail_closed(tmp_path: Path, case: str) -> None:
    if case in {'native-sequence', 'duplicate', 'after-fence', 'time'}:
        writer, rows, _, _, _ = written(tmp_path)
        row = deepcopy(rows[0])
        if case == 'after-fence':
            row['sequence'] = len(rows) + 1; row['record_ref'] = 'fresh-after-fence'
        elif case == 'time':
            row['sequence'] = len(rows) + 1; row['at'] = '2020-01-01T00:00:00.000000Z'
        with pytest.raises(AssemblyError):
            writer.append(canonical_bytes(row), parse_utc(row['at']))
        assert writer.failed
        return
    writer, _, _, name, pin = written(tmp_path)
    if case == 'hash':
        pin = 'f' * 64
    elif case in {'missing', 'torn'}:
        path = writer.root / 'segments' / 'segment-0000.jsonl'
        if case == 'missing':
            path.unlink()
        else:
            path.write_bytes(path.read_bytes()[:-1])
    else:
        from dataclasses import replace
        writer.spec = replace(writer.spec, **{
            'native_scope_sha256' if case == 'wrong-scope' else 'incarnation_sha256': 'f' * 64})
    with pytest.raises((AssemblyError, OSError, ValueError)):
        verify_native_export(writer.root, name, pin, writer.spec, writer.limits)


@pytest.mark.parametrize('role', ['PRODUCER', 'COLLECTOR'])
def test_actual_java_4097_rows_rotation_and_old_limit(tmp_path: Path, role: str) -> None:
    # The command explicitly supplies fresh Java fixture artifacts; no Java or
    # external process is launched by this test, and no live telemetry is used.
    fixture_root = Path(os.environ['DV2_NATIVE_JAVA_FIXTURES'])
    child = fixture_root / role.lower()
    assert json.loads((child / 'result.json').read_bytes())['status'] == 'PASS'
    blobs = (child / (role.lower() + '.jsonl')).read_bytes().splitlines(keepends=True)
    assert len(blobs) == 4097
    first = json.loads(blobs[0]); last = json.loads(blobs[-1])
    spec = NativeSpec(role, 2, first.get('run_id', first.get('collection_run_id')),
                      first['scope_sha256'], 'a' * 64,
                      first.get('schema_bundle_sha256', 'e' * 64), 'b' * 64, role.lower())
    limits = SegmentLimits(rows=4096, segment_bytes=8 * 1024 * 1024)
    at = parse_utc(first['at'])
    writer = NativeSegmentExport(tmp_path / 'java-native', spec, limits, at)
    for raw in blobs:
        writer.append(raw, at)
    name, pin = writer.checkpoint(at)
    export = verify_native_export(writer.root, name, pin, spec, limits)
    assert export.summary.records == 4097 and export.summary.segments == 2
    assert last['sequence'] == 4097 and export.records[-1]['sequence'] == 4097
    with pytest.raises(AssemblyError, match='BOUNDED_P1_P2_CUT_REQUIRED'):
        legacy_projection_rows(export)


@pytest.mark.parametrize('role', ['PRODUCER', 'COLLECTOR'])
def test_v1_schema_cannot_accept_v2_large_native_sequence(role: str) -> None:
    from jsonschema import Draft202012Validator

    from sentinel_dataset_v2.native_segment_export import row_schema
    rows, _ = fixture(role, 1)
    row = deepcopy(rows[-1]); row['sequence'] = 4096
    assert Draft202012Validator(row_schema(role, 1)).is_valid(row)
    row['sequence'] = 4097
    assert not Draft202012Validator(row_schema(role, 1)).is_valid(row)
    row['schema_version'] = VERSIONS[row['schema_version']]
    assert Draft202012Validator(row_schema(role, 2)).is_valid(row)


def test_export_overflow_and_reuse_preserve_originals(tmp_path: Path) -> None:
    writer, _, _, _, _ = written(tmp_path)
    before = {str(p.relative_to(writer.root)): p.read_bytes() for p in writer.root.rglob('*') if p.is_file()}
    writer.exports = 2048
    with pytest.raises(AssemblyError, match='RETENTION_OVERFLOW'):
        writer.checkpoint(parse_utc('2026-10-15T00:10:00.000000Z'))
    with pytest.raises(FileExistsError):
        NativeSegmentExport(writer.root, writer.spec, writer.limits,
                            parse_utc('2026-10-15T00:00:00.000000Z'))
    assert before == {str(p.relative_to(writer.root)): p.read_bytes()
                      for p in writer.root.rglob('*') if p.is_file()}
