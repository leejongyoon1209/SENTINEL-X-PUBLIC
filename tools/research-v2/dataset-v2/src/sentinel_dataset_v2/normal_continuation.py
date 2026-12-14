"""Verify a bounded chain of original, independently pinned finite B2 segments.

Each segment is one existing sealed Collector sidecar and its native poll files.
Only the journal transport is continued. Neither a broker commit nor an as-of
coverage decision follows from an offset frontier or from a local seal.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .canonical import parse_utc
from .journal_segments import ZERO, no_links
from .local_native_emission import read_emission
from .sealed import digest, object_json, require


VERSION = "local-finite-b2-continuation-v1"
MAX_SEGMENTS = 64
MAX_FRAME_BYTES = 16384
MAX_SEGMENT_BYTES = 8 * 1024 * 1024

Partition = tuple[str, int]
HTTP_TOPICS = frozenset({"sentinel.telemetry.v2.http-request", "sentinel.telemetry.v2.http-response"})


@dataclass(frozen=True)
class Frontier:
    consumer_id: str
    ownership: str
    next_offset: int


@dataclass(frozen=True)
class HttpBacklog:
    """Broker offset distances at verified polls, without a coverage claim."""

    samples: int
    first_known_at: datetime
    last_known_at: datetime
    first_pending_offsets: int
    last_pending_offsets: int
    peak_pending_offsets: int
    delivered_offsets: int


@dataclass(frozen=True)
class Continuation:
    head_sha256: str
    segments: int
    frames: int
    deliveries: int
    frontiers: dict[Partition, Frontier]
    last_seal_at: datetime
    http_backlog: dict[Partition, HttpBacklog]


def _bounded_pinned_bytes(path: Path, maximum: int, pin: str) -> bytes:
    no_links(path)
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(len(raw) <= maximum and digest(raw) == pin, "CONTINUATION_PIN_OR_LIMIT")
    return raw


def verify_collector_segments(
    root: Path,
    segment_pins: tuple[str, ...],
    binding: dict[str, Any],
    bootstrap: Mapping[Partition, Frontier],
    validate_native: Callable[[dict[str, Any]], bool],
    validate_finite_b2: Callable[[int, str, list[dict[str, Any]]], bool],
) -> Continuation:
    """Read one sealed chunk at a time. Pins and bootstrap come from the caller.

    A segment's descriptor pins the exact sidecar bytes and previous descriptor.
    The caller supplies the complete ordered chain through the final local seal.
    Its local poll numbering may restart; Kafka offsets and ownership may not.
    Successful verification leaves availability, external custody, and commit
    authority with their existing validators. This API does not resume a writer.
    """
    require(binding.get("role") == "COLLECTOR", "CONTINUATION_ROLE")
    require(0 < len(segment_pins) <= MAX_SEGMENTS, "CONTINUATION_SEGMENT_LIMIT")
    require(0 < len(bootstrap) <= 64 and all(
        isinstance(v, Frontier) and v.consumer_id and v.ownership
        and type(v.next_offset) is int and v.next_offset >= 0 for v in bootstrap.values()
    ), "CONTINUATION_BOOTSTRAP")
    frontiers = dict(bootstrap)
    assignments: dict[str, set[Partition]] = {}
    for partition, frontier in frontiers.items():
        assignments.setdefault(frontier.consumer_id, set()).add(partition)
    require(0 < len(assignments) <= 5, "CONTINUATION_BOOTSTRAP")
    seen_partitions: set[Partition] = set()
    seen_ledgers: set[str] = set()
    http: dict[Partition, HttpBacklog] = {}
    http_end_offsets: dict[Partition, int] = {}
    previous, last_seal = ZERO, None
    frames = deliveries = 0
    for index, pin in enumerate(segment_pins, 1):
        segment = root / f"segment-{index:04d}"
        descriptor = object_json(_bounded_pinned_bytes(segment / "segment.json", 512 * 1024, pin))
        require(set(descriptor) == {"version", "index", "previous_sha256", "facts", "final"}
                and descriptor["version"] == VERSION and type(descriptor["index"]) is int
                and descriptor["index"] == index and descriptor["previous_sha256"] == previous,
                "CONTINUATION_DESCRIPTOR")
        require(descriptor["final"] is (index == len(segment_pins)), "CONTINUATION_FINAL_SEAL")
        facts = descriptor["facts"]
        require(type(facts) is dict and 1 < len(facts) <= 4097 and "seal.json" in facts,
                "CONTINUATION_FRAME_LIMIT")
        facts_root = segment / "facts"

        def check_b2(directory: str, rows: list[dict[str, Any]]) -> bool:
            return validate_finite_b2(index, directory, rows)

        emission = read_emission(facts_root, facts, binding, validate_native,
                                 native_root=segment / "native", finite_polls=True,
                                 validate_finite_b2=check_b2)
        size = 0
        for ordinal in range(1, len(emission.frames) + 1):
            name = f"{ordinal:06d}.json"
            size += len(_bounded_pinned_bytes(facts_root / name, MAX_FRAME_BYTES, facts[name]))
            require(size <= MAX_SEGMENT_BYTES, "CONTINUATION_BYTE_LIMIT")
        first_known = parse_utc(emission.frames[0]["known_at"])
        seal = parse_utc(emission.sealed_at)
        require(last_seal is None or last_seal <= first_known, "CONTINUATION_OVERLAPPING_SEGMENTS")
        native_acceptance = {}
        for frame in emission.frames:
            data = frame["data"]
            if frame["kind"] == "POLL":
                known_at = parse_utc(frame["known_at"])
                for p in data["positions"]:
                    if p["topic"] not in HTTP_TOPICS:
                        continue
                    partition = p["topic"], p["partition"]
                    cursor, end = p["position"], p.get("end")
                    require(partition in bootstrap and type(cursor) is int and type(end) is int
                            and 0 <= cursor <= end <= 2**63 - 1, "HTTP_BROKER_END_INVALID")
                    require(end >= http_end_offsets.get(partition, end), "HTTP_BROKER_END_REVERSED")
                    http_end_offsets[partition] = end
                    pending = end - cursor
                    previous_sample = http.get(partition)
                    http[partition] = HttpBacklog(
                        previous_sample.samples + 1 if previous_sample else 1,
                        previous_sample.first_known_at if previous_sample else known_at,
                        known_at,
                        previous_sample.first_pending_offsets if previous_sample else pending,
                        pending,
                        max(previous_sample.peak_pending_offsets, pending) if previous_sample else pending,
                        cursor - bootstrap[partition].next_offset,
                    )
            if frame["kind"] == "NATIVE":
                native = frame["native"]
                require(native["phase"] not in {"ACK_UNKNOWN", "PROCESSING_UNKNOWN"},
                        "CONTINUATION_NATIVE_UNKNOWN")
                native_acceptance[frame["_poll_directory"]] = frame["_b2_accepted"]
                if native["phase"] == "ENROLLED":
                    ledger = native["ledger_id"]
                    require(ledger not in seen_ledgers, "CONTINUATION_REPLAYED_LEDGER")
                    seen_ledgers.add(ledger)
                deliveries += int(native["phase"] == "DELIVERY")
            if frame["kind"] != "POLL_B2" or data["phase"] != "CLOSED":
                continue
            require(native_acceptance[data["native_directory"]]
                    or data.get("service_accounting") is not None, "CONTINUATION_B2_REJECTED")
            require(last_seal is None or last_seal <= parse_utc(data["started_at"]),
                    "CONTINUATION_POLL_CROSSES_SEAL")
            consumer, ownership = data["consumer_id"], data["ownership"]
            before = {(p["topic"], p["partition"]): p["position"] for p in data["before"]}
            after = {(p["topic"], p["partition"]): p["position"] for p in data["after"]}
            require(before.keys() == assignments.get(consumer), "CONTINUATION_ASSIGNMENT_CHANGED")
            for partition, position in before.items():
                require(frontiers[partition] == Frontier(consumer, ownership, position),
                        "CONTINUATION_OFFSET_OR_OWNERSHIP")
                frontiers[partition] = Frontier(consumer, ownership, after[partition])
                seen_partitions.add(partition)
        frames += len(emission.frames)
        previous, last_seal = pin, seal
    require(seen_partitions == frontiers.keys() and last_seal is not None,
            "CONTINUATION_PARTITION_NOT_OBSERVED")
    return Continuation(previous, len(segment_pins), frames, deliveries, frontiers, last_seal, http)
