"""Bounded OFFLINE evidence storage, not a native producer/collector writer.

Original record bytes and native sequence numbers are preserved. The outer
sequence is separate. Sealing a segment is NOT a B1 FENCE, Source retirement,
Kafka commit, or proof of custody/durable availability. Those require an
independently authenticated cut. No deletion, repair or automatic resume exists.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .canonical import canonical_bytes, canonical_sha256, format_utc, parse_utc
from .sealed import require

VERSION = "dv2-offline-journal-segments-v1"
ZERO = "0" * 64


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def decode(raw: bytes) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        require(len(items) == len(dict(items)), "SEGMENT_DUPLICATE_JSON_KEY")
        return dict(items)
    result = json.loads(raw, object_pairs_hook=pairs)
    require(type(result) is dict, "SEGMENT_RECORD_SHAPE")
    return result


def no_links(path: Path) -> os.stat_result | None:
    """Check every existing component without following it, and return leaf metadata."""
    leaf = None
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except (FileNotFoundError, NotADirectoryError):
            continue
        require(not stat.S_ISLNK(info.st_mode)
                and not getattr(info, "st_file_attributes", 0) & 0x400,
                "SEGMENT_REPARSE_OR_LINK")
        if part == path:
            leaf = info
    return leaf


@dataclass(frozen=True)
class SegmentLimits:
    rows: int = 4096
    segments: int = 64
    record_bytes: int = 8192
    segment_bytes: int = 4 * 1024 * 1024
    total_bytes: int = 64 * 1024 * 1024

    def validate(self) -> None:
        require(all(type(v) is int and v > 0 for v in asdict(self).values()),
                "SEGMENT_LIMITS")
        require(self.rows <= 4096 and self.segments <= 256
                and self.record_bytes <= 16384 and self.segment_bytes <= 8 * 1024 * 1024
                and self.total_bytes <= 128 * 1024 * 1024,
                "SEGMENT_LIMITS")


def binding_check(binding: dict[str, str]) -> None:
    require(set(binding) == {"scope_sha256", "stream_id", "incarnation_sha256", "role"}
            and binding["role"] in {"PRODUCER", "COLLECTOR"}
            and re.fullmatch(r"[a-z][a-z0-9-]{0,63}", binding["stream_id"]) is not None
            and all(re.fullmatch(r"[0-9a-f]{64}", binding[k]) is not None
                    for k in ("scope_sha256", "incarnation_sha256")), "SEGMENT_BINDING")


@dataclass(frozen=True)
class SegmentSummary:
    head: str
    records: int
    segments: int
    bytes: int
    sealed_at: datetime
    final: bool
    # Original native records, never rebased into an invented B1/B2 stream.
    record_hashes: tuple[str, ...]
    canonical_record_hashes: tuple[str, ...]
    binding_sha256: str


class SegmentWriter:
    """Fresh-root prototype. Failure latches; partial files are preserved.

    Each row and seal file is flushed/fsynced. This alone does not prove storage
    durability after an OS/power failure; the custody observer must attest it.
    Total cap includes metadata and reserves room for a seal before each append.
    Same-owner malicious writers are not excluded by this offline file API.
    """

    def __init__(self, root: Path, binding: dict[str, str], limits: SegmentLimits,
                 started_at: datetime) -> None:
        limits.validate()
        binding_check(binding)
        no_links(root)
        self.root, self.binding, self.limits = root, dict(binding), limits
        self.last_at = parse_utc(format_utc(started_at))
        self.failed = False
        self.final = False
        self.index = self.sequence = self.total = 0
        self.previous = ZERO
        self.rows: list[bytes] = []
        self.record_hashes: set[str] = set()
        # Bounded by total records; catches duplicate record_ref with changed bytes.
        self.record_refs: set[str] = set()
        self.file_ids: dict[str, tuple[int, int]] = {}
        root.mkdir(exist_ok=False)
        info = root.stat()
        self.root_id = (info.st_dev, info.st_ino)
        self._write("binding.json", canonical_bytes({"version": VERSION, "binding": binding,
                                                     "limits": asdict(limits)}))

    def _write(self, name: str, raw: bytes) -> None:
        require(self.total + len(raw) <= self.limits.total_bytes, "SEGMENT_RETENTION_OVERFLOW")
        no_links(self.root)
        with (self.root / name).open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        self.total += len(raw)

    def _check_root(self) -> None:
        no_links(self.root)
        info = self.root.stat()
        require((info.st_dev, info.st_ino) == self.root_id, "SEGMENT_ROOT_CHANGED")

    def append(self, raw: bytes, at: datetime) -> None:
        require(not self.failed and not self.final, "SEGMENT_WRITER_CLOSED")
        try:
            stamp = parse_utc(format_utc(at))
            self._check_root()
            require(stamp >= self.last_at, "SEGMENT_TIME_REVERSED")
            require(len(raw) <= self.limits.record_bytes, "SEGMENT_RECORD_LIMIT")
            value = decode(raw)
            digest = sha(raw)
            ref = value.get("record_ref", "hash-" + digest[:59])
            require(type(ref) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,63}", ref) is not None,
                    "SEGMENT_NATIVE_RECORD_REF")
            require(digest not in self.record_hashes and ref not in self.record_refs,
                    "SEGMENT_DUPLICATE_OR_REDELIVERY")
            if self.rows and len(self.rows) >= self.limits.rows:
                self._seal(stamp, False)
            require(self.index < self.limits.segments, "SEGMENT_RETENTION_OVERFLOW")
            row = canonical_bytes({"sequence": self.sequence + 1,
                                   "record_sha256": digest, "record_base64":
                                   base64.b64encode(raw).decode("ascii"),
                                   "at": format_utc(stamp)}) + b"\n"
            if self.rows and sum(map(len, self.rows)) + len(row) > self.limits.segment_bytes:
                self._seal(stamp, False)
            require(self.index < self.limits.segments, "SEGMENT_RETENTION_OVERFLOW")
            require(len(row) <= self.limits.segment_bytes,
                    "SEGMENT_BYTE_LIMIT")
            # 4096 bytes covers the bounded seal; never leave an accepted row
            # which cannot be sealed solely because retention was exhausted.
            require(self.total + len(row) + 4096 <= self.limits.total_bytes,
                    "SEGMENT_RETENTION_OVERFLOW")
            path = self.root / f"segment-{self.index:04d}.jsonl"
            no_links(path)
            mode = "ab" if self.rows else "xb"
            if self.rows:
                info = path.stat()
                require((info.st_dev, info.st_ino) == self.file_ids[path.name]
                        and info.st_size == sum(map(len, self.rows)), "SEGMENT_FILE_CHANGED")
            with path.open(mode) as stream:
                info = os.fstat(stream.fileno())
                current_id = (info.st_dev, info.st_ino)
                require(info.st_nlink == 1 and (not self.rows
                        or current_id == self.file_ids[path.name]), "SEGMENT_FILE_CHANGED")
                stream.write(row)
                stream.flush()
                os.fsync(stream.fileno())
                self.file_ids[path.name] = current_id
            self.total += len(row)
            self.rows.append(row)
            self.sequence += 1
            self.record_hashes.add(digest)
            self.record_refs.add(ref)
            self.last_at = stamp
        except BaseException:
            self.failed = True
            raise

    def _seal(self, at: datetime, final: bool) -> str:
        self._check_root()
        require(bool(self.rows) or final and self.index == 0, "SEGMENT_EMPTY_SEAL")
        if not self.rows:
            self._write(f"segment-{self.index:04d}.jsonl", b"")
        seal = {"version": VERSION, "binding": self.binding, "index": self.index,
                "previous_sha256": self.previous, "first_sequence":
                self.sequence - len(self.rows) + 1, "last_sequence": self.sequence,
                "rows": len(self.rows), "data_sha256": sha(b"".join(self.rows)),
                "sealed_at": format_utc(at), "final": final}
        raw = canonical_bytes(seal)
        self._write(f"seal-{self.index:04d}.json", raw)
        self.previous = sha(raw)
        self.rows = []
        self.index += 1
        return self.previous

    def finish(self, at: datetime) -> str:
        require(not self.failed and not self.final, "SEGMENT_WRITER_CLOSED")
        try:
            stamp = parse_utc(format_utc(at))
            require(stamp >= self.last_at, "SEGMENT_TIME_REVERSED")
            head = self._seal(stamp, True)
            self.final = True
            return head
        except BaseException:
            self.failed = True
            raise

    def checkpoint(self, at: datetime) -> str:
        """Seal an immutable prefix without ending the Source or this writer."""
        require(not self.failed and not self.final, "SEGMENT_WRITER_CLOSED")
        try:
            stamp = parse_utc(format_utc(at))
            require(stamp >= self.last_at, "SEGMENT_TIME_REVERSED")
            head = self._seal(stamp, False)
            self.last_at = stamp
            return head
        except BaseException:
            self.failed = True
            raise


def verify_segments(root: Path, binding: dict[str, str], limits: SegmentLimits,
                    expected_head: str, *, native_validator: Callable[[dict[str, Any]], bool],
                    prefix_segments: int | None = None,
                    ) -> SegmentSummary:
    """Verify a complete sealed chain. expected_head MUST come from custody.

    This returns structural findings, never coverage. A crash/open tail, missing
    tail/anchor, duplicate native ref or changed identity rejects the whole cut.
    Restarts require a fresh incarnation/root and a new independent interval cut;
    this implementation deliberately cannot resume a partial native stream.
    """
    limits.validate()
    binding_check(binding)
    require(re.fullmatch(r"[0-9a-f]{64}", expected_head) is not None,
            "SEGMENT_INDEPENDENT_HEAD_REQUIRED")
    no_links(root)
    files = []
    if prefix_segments is not None:
        require(type(prefix_segments) is int and 0 < prefix_segments <= limits.segments,
                "SEGMENT_PREFIX_BOUND")
        # Only an independently bound head/count can select this path. Later
        # mutable/open files cannot revise the as-of prefix, even to failure.
        files = [root / 'binding.json'] + [root / f'{prefix}-{i:04d}.{ext}'
            for i in range(prefix_segments)
            for prefix, ext in (('segment', 'jsonl'), ('seal', 'json'))]
    else:
        for child in root.iterdir():
            files.append(child)
            require(len(files) <= 1 + 2 * limits.segments, "SEGMENT_FILE_LIMIT")
    files.sort()
    require(all(p.is_file() and p.name == "binding.json" or
                p.is_file() and re.fullmatch(r"(?:segment-\d{4}\.jsonl|seal-\d{4}\.json)", p.name)
                for p in files), "SEGMENT_UNEXPECTED_FILE")
    total = 0

    def read(path: Path, cap: int) -> bytes:
        nonlocal total
        no_links(path)
        with path.open("rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                    "SEGMENT_FILE_IDENTITY")
            raw = stream.read(min(before.st_size + 1, cap + 1))
            after = os.fstat(stream.fileno())
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                and len(raw) == before.st_size, "SEGMENT_FILE_CHANGED")
        require(len(raw) <= cap, "SEGMENT_BYTE_LIMIT")
        total += len(raw)
        require(total <= limits.total_bytes, "SEGMENT_RETENTION_OVERFLOW")
        return raw

    marker = decode(read(root / "binding.json", 4096))
    require(marker == {"version": VERSION, "binding": binding, "limits": asdict(limits)},
            "SEGMENT_BINDING")
    count = (len(files) - 1) // 2
    expected = {"binding.json"} | {f"{prefix}-{i:04d}.{ext}"
                for i in range(count) for prefix, ext in (("segment", "jsonl"), ("seal", "json"))}
    require({p.name for p in files} == expected and count > 0, "SEGMENT_MISSING_OR_OPEN_TAIL")
    previous, sequence = ZERO, 0
    hashes: list[str] = []
    hash_set: set[str] = set()
    canonical_hashes: list[str] = []
    refs: set[str] = set()
    last_at: datetime | None = None
    seal_at: datetime | None = None
    final = False
    for index in range(count):
        require(not final, "SEGMENT_AFTER_FINAL")
        raw = read(root / f"segment-{index:04d}.jsonl", limits.segment_bytes)
        lines = raw.splitlines(keepends=True)
        require((0 < len(lines) <= limits.rows or len(lines) == 0 and count == 1)
                and all(x.endswith(b"\n") for x in lines),
                "SEGMENT_TORN_OR_ROW_LIMIT")
        first = sequence + 1
        for line in lines:
            row = decode(line)
            require(set(row) == {"sequence", "record_sha256", "record_base64", "at"}
                    and type(row["sequence"]) is int and row["sequence"] == sequence + 1,
                    "SEGMENT_SEQUENCE")
            native = base64.b64decode(row["record_base64"], validate=True)
            require(len(native) <= limits.record_bytes and sha(native) == row["record_sha256"],
                    "SEGMENT_RECORD_HASH")
            value = decode(native)
            require(native_validator(value), "SEGMENT_NATIVE_RECORD_REJECTED")
            ref = value.get("record_ref", "hash-" + sha(native)[:59])
            require(type(ref) is str, "SEGMENT_NATIVE_RECORD_REF")
            require(ref not in refs and sha(native) not in hash_set,
                    "SEGMENT_DUPLICATE_OR_REDELIVERY")
            at = parse_utc(row["at"])
            require(last_at is None or at >= last_at, "SEGMENT_TIME_REVERSED")
            require(seal_at is None or at >= seal_at, "SEGMENT_ROTATION_TIME")
            last_at = at
            hashes.append(sha(native))
            hash_set.add(sha(native))
            canonical_hashes.append(canonical_sha256(value))
            refs.add(ref)
            sequence += 1
        seal_raw = read(root / f"seal-{index:04d}.json", 4096)
        seal = decode(seal_raw)
        require(set(seal) == {"version", "binding", "index", "previous_sha256",
                             "first_sequence", "last_sequence", "rows", "data_sha256",
                             "sealed_at", "final"}, "SEGMENT_SEAL_SHAPE")
        require(seal["version"] == VERSION and seal["binding"] == binding
                and seal["index"] == index and seal["previous_sha256"] == previous
                and seal["data_sha256"] == sha(raw)
                and seal["first_sequence"] == first and seal["last_sequence"] == sequence
                and seal["rows"] == len(lines) and type(seal["final"]) is bool,
                "SEGMENT_CHAIN_BINDING")
        seal_at = parse_utc(seal["sealed_at"])
        require(last_at is None or last_at <= seal_at, "SEGMENT_SEAL_TIME")
        final = seal["final"]
        previous = sha(seal_raw)
    require(previous == expected_head, "SEGMENT_HEAD_MISMATCH")
    require((final or prefix_segments is not None) and seal_at is not None, "SEGMENT_INCOMPLETE")
    assert seal_at is not None
    return SegmentSummary(previous, sequence, count, total, seal_at, final, tuple(hashes),
                          tuple(canonical_hashes), canonical_sha256(binding))
