"""Offline synthetic native B1 records; no existing evidence is read or written."""

from __future__ import annotations

import importlib
import json
from datetime import timedelta
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from test_journal_coverage import PREFLIGHT

from sentinel_dataset_v2.canonical import canonical_bytes, parse_utc
from sentinel_dataset_v2.journal_segments import SegmentLimits, SegmentWriter, verify_segments
from sentinel_dataset_v2.sealed import AssemblyError

T = parse_utc('2026-11-08T00:00:00.000000Z')
BINDING = {'scope_sha256': 'a' * 64, 'stream_id': 'producer',
           'incarnation_sha256': 'b' * 64, 'role': 'PRODUCER'}


@pytest.fixture(autouse=True)
def preflight(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(PREFLIGHT))


def native():
    bundle, _, _ = importlib.import_module('b1_synthetic').fixture()
    schema = importlib.import_module('b1_producer').schema()['properties']['journal']['items']
    return bundle['journal'], Draft202012Validator(schema).is_valid


def written(tmp_path: Path):
    rows, validator = native()
    limits = SegmentLimits(rows=3)
    root = tmp_path / 'segments'
    writer = SegmentWriter(root, BINDING, limits, T)
    for index, row in enumerate(rows):
        writer.append(canonical_bytes(row), T + timedelta(seconds=index))
    head = writer.finish(T + timedelta(seconds=len(rows)))
    return root, limits, head, rows, validator


def test_rotation_preserves_native_rows_and_fence(tmp_path: Path) -> None:
    root, limits, head, rows, validate = written(tmp_path)
    result = verify_segments(root, BINDING, limits, head, native_validator=validate)
    assert result.records == len(rows) and result.segments > 1 and result.final
    assert rows[-1]['kind'] == 'FENCE'
    assert result.bytes == sum(p.stat().st_size for p in root.iterdir())
    # Native sequence/UUID/ref values are validated unchanged across all segments.
    assert len(result.record_hashes) == len(rows)


@pytest.mark.parametrize('case', ['missing', 'torn', 'changed', 'chain', 'duplicate',
                                  'wrong-scope', 'head', 'after-final'])
def test_corrupted_segments_reject(tmp_path: Path, case: str) -> None:
    root, limits, head, _, validate = written(tmp_path)
    binding = BINDING
    if case == 'missing':
        (root / 'seal-0000.json').unlink()
    elif case in {'torn', 'changed', 'duplicate'}:
        p = root / 'segment-0000.jsonl'; data = p.read_bytes()
        p.write_bytes(data[:-1] if case == 'torn' else data + b'{}\n' if case == 'changed'
                      else data.splitlines(keepends=True)[0] + data)
    elif case in {'chain', 'after-final'}:
        p = root / 'seal-0000.json'; obj = json.loads(p.read_bytes())
        obj['previous_sha256' if case == 'chain' else 'final'] = 'f' * 64 if case == 'chain' else True
        p.write_bytes(canonical_bytes(obj))
    elif case == 'wrong-scope':
        binding = {**BINDING, 'scope_sha256': 'f' * 64}
    else:
        head = 'f' * 64
    with pytest.raises((AssemblyError, ValueError)):
        verify_segments(root, binding, limits, head, native_validator=validate)


def test_crash_restart_never_resumes_partial_root(tmp_path: Path) -> None:
    rows, validator = native(); limits = SegmentLimits(rows=2)
    root = tmp_path / 'crash'
    writer = SegmentWriter(root, BINDING, limits, T)
    writer.append(canonical_bytes(rows[0]), T)
    before = {p.name: p.read_bytes() for p in root.iterdir()}
    with pytest.raises(AssemblyError, match='MISSING_OR_OPEN_TAIL'):
        verify_segments(root, BINDING, limits, 'a' * 64, native_validator=validator)
    with pytest.raises(FileExistsError):
        SegmentWriter(root, BINDING, limits, T)
    assert before == {p.name: p.read_bytes() for p in root.iterdir()}
    restart = SegmentWriter(tmp_path / 'fresh-restart', {**BINDING, 'incarnation_sha256': 'c' * 64}, limits, T)
    restart.append(canonical_bytes(rows[0]), T)
    restart.finish(T)
    # A new stream does not repair or cover the interrupted previous incarnation.


@pytest.mark.parametrize('case', ['rows', 'bytes', 'duplicate', 'time'])
def test_bounded_overflow_latches_without_deleting(tmp_path: Path, case: str) -> None:
    rows, _ = native()
    limits = SegmentLimits(rows=1, segments=1) if case == 'rows' else SegmentLimits(
        total_bytes=5000 if case == 'bytes' else 65536)
    writer = SegmentWriter(tmp_path / 'bounded', BINDING, limits, T)
    if case == 'bytes':
        with pytest.raises(AssemblyError, match='RETENTION_OVERFLOW'):
            for row in rows:
                writer.append(canonical_bytes(row), T)
    else:
        writer.append(canonical_bytes(rows[0]), T)
        with pytest.raises(AssemblyError):
            writer.append(canonical_bytes(rows[0] if case == 'duplicate' else rows[1]),
                          T - timedelta(seconds=1) if case == 'time' else T)
    before = {p.name: p.read_bytes() for p in writer.root.iterdir()}
    with pytest.raises(AssemblyError, match='WRITER_CLOSED'):
        writer.append(canonical_bytes(rows[-1]), T)
    assert before == {p.name: p.read_bytes() for p in writer.root.iterdir()}


def test_incomplete_retention_cut_cannot_hide_dropped_tail(tmp_path: Path) -> None:
    root, limits, _, _, validate = written(tmp_path)
    first_seal = min(root.glob('seal-*'))
    from sentinel_dataset_v2.journal_segments import sha
    # A stale independent head cannot authenticate later records.
    with pytest.raises(AssemblyError, match='HEAD_MISMATCH'):
        verify_segments(root, BINDING, limits, sha(first_seal.read_bytes()), native_validator=validate)


def test_empty_storage_is_structural_only(tmp_path: Path) -> None:
    limits = SegmentLimits()
    writer = SegmentWriter(tmp_path / 'empty', BINDING, limits, T)
    head = writer.finish(T)
    result = verify_segments(writer.root, BINDING, limits, head, native_validator=lambda r: False)
    assert result.records == 0 and result.final
    # No coverage API exists here: only independently observed active sensor
    # evidence can turn zero native rows into OBSERVED_EMPTY.


def test_file_replacement_and_write_failure_preserve_partial(tmp_path: Path,
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    rows, _ = native(); limits = SegmentLimits()
    writer = SegmentWriter(tmp_path / 'replaced', BINDING, limits, T)
    writer.append(canonical_bytes(rows[0]), T)
    path = writer.root / 'segment-0000.jsonl'
    path.rename(writer.root / 'retained-partial.jsonl')
    path.write_bytes(b'unchanged foreign file')
    with pytest.raises(AssemblyError, match='FILE_CHANGED'):
        writer.append(canonical_bytes(rows[1]), T)
    assert path.read_bytes() == b'unchanged foreign file'
    fresh = SegmentWriter(tmp_path / 'write-failed', BINDING, limits, T)
    import sentinel_dataset_v2.journal_segments as module

    def fail(_fd: int) -> None:
        raise OSError('synthetic fsync failure')
    monkeypatch.setattr(module.os, 'fsync', fail)
    with pytest.raises(OSError):
        fresh.append(canonical_bytes(rows[0]), T)
    assert fresh.failed and (fresh.root / 'segment-0000.jsonl').exists()
    with pytest.raises(AssemblyError, match='WRITER_CLOSED'):
        fresh.finish(T)


@pytest.mark.parametrize('limits', [SegmentLimits(rows=4097), SegmentLimits(segments=257),
                                  SegmentLimits(total_bytes=128 * 1024 * 1024 + 1)])
def test_caps_cannot_silently_expand(limits: SegmentLimits) -> None:
    with pytest.raises(AssemblyError, match='SEGMENT_LIMITS'):
        limits.validate()


def test_byte_rotation_is_not_a_source_fence(tmp_path: Path) -> None:
    rows, validator = native()
    limits = SegmentLimits(rows=4096, segment_bytes=1400)
    writer = SegmentWriter(tmp_path / 'bytes', BINDING, limits, T)
    for row in rows:
        writer.append(canonical_bytes(row), T)
    head = writer.finish(T)
    result = verify_segments(writer.root, BINDING, limits, head, native_validator=validator)
    assert result.segments > 1 and result.records == len(rows)


def test_missing_anchor_and_native_schema_reject(tmp_path: Path) -> None:
    root, limits, head, _, _ = written(tmp_path)
    with pytest.raises(AssemblyError, match='INDEPENDENT_HEAD_REQUIRED'):
        verify_segments(root, BINDING, limits, '', native_validator=lambda r: True)
    with pytest.raises(AssemblyError, match='NATIVE_RECORD_REJECTED'):
        verify_segments(root, BINDING, limits, head, native_validator=lambda r: False)
