"""Synthetic segmented transport using the existing JVM poll fixture's native bytes."""

from copy import deepcopy
from pathlib import Path

import pytest

from sentinel_dataset_v2.canonical import canonical_bytes
from sentinel_dataset_v2.journal_segments import ZERO
from sentinel_dataset_v2.normal_continuation import Frontier, VERSION, verify_collector_segments
from sentinel_dataset_v2.sealed import AssemblyError, digest
from test_per_poll_b2_emission import WORK, existing_b2, existing_verifiers, inputs


def segmented(root: Path, mutation: str = ""):
    originals = inputs()[1].frames
    closures = [f for f in originals if f["kind"] == "POLL_B2" and f["data"]["phase"] == "CLOSED"]
    consumer = next(f["data"]["consumer_id"] for f in closures
                    if {p["topic"] for p in f["data"]["before"]} == {
                        "sentinel.telemetry.v2.http-request", "sentinel.telemetry.v2.http-response"})
    polls = [f for f in closures if f["data"]["consumer_id"] == consumer]
    assert len(polls) >= 2
    if mutation == "skip":
        first_after = polls[0]["data"]["after"]
        polls = [polls[0], next(f for f in polls[2:] if f["data"]["before"] != first_after)]
    elif mutation == "replay":
        polls = [polls[0], polls[0]]
    else:
        polls = polls[:2]
    binding = deepcopy(polls[0]["binding"])
    bootstrap = {(p["topic"], p["partition"]): Frontier(consumer, polls[0]["data"]["ownership"], p["position"])
                 for p in polls[0]["data"]["before"]}
    previous_descriptor = ZERO
    pins = []
    for index, closure in enumerate(polls, 1):
        poll = closure["data"]["poll_id"]
        new_poll = "poll-000001"
        segment = root / f"segment-{index:04d}"
        facts, native = segment / "facts", segment / "native" / new_poll
        facts.mkdir(parents=True)
        native.mkdir(parents=True)
        for name in closure["data"]["native_files"]:
            raw = (WORK / "synthetic-normal-final" / "collector-native" / poll / name).read_bytes()
            (native / name).write_bytes(raw)
        previous = ZERO
        fact_pins = {}
        for frame in originals:
            data = frame["data"]
            if data.get("poll_id") != poll and frame.get("_poll_directory") != poll:
                continue
            row = {k: deepcopy(v) for k, v in frame.items() if not k.startswith("_") and k != "native"}
            data = row["data"]
            if data.get("poll_id") == poll:
                data["poll_id"] = new_poll
            if data.get("native_directory") == poll:
                data["native_directory"] = new_poll
            if index == 2 and mutation == "owner" and "ownership" in data:
                data["ownership"] = "f" * 64
            if row["kind"] == "POLL" and mutation in {"pending", "truncated"}:
                pending = 5 if index == 1 else 7 if mutation == "pending" else 0
                for pos in data["positions"]:
                    pos["end"] = pos["position"] + pending
            row.update(sequence=len(fact_pins) + 1, previous=previous)
            raw = canonical_bytes(row)
            name = f"{row['sequence']:06d}.json"
            (facts / name).write_bytes(raw)
            previous = fact_pins[name] = digest(raw)
        seal = {"version": "local-native-facts-v1", "binding": binding,
                "count": len(fact_pins), "files": fact_pins, "head": previous,
                "sealed_at": closure["known_at"]}
        raw = canonical_bytes(seal)
        (facts / "seal.json").write_bytes(raw)
        fact_pins["seal.json"] = digest(raw)
        descriptor = {"version": VERSION, "index": index, "facts": fact_pins,
                      "previous_sha256": previous_descriptor if mutation != "link" else "f" * 64,
                      "final": index == len(polls)}
        raw = canonical_bytes(descriptor)
        (segment / "segment.json").write_bytes(raw)
        previous_descriptor = digest(raw)
        pins.append(previous_descriptor)
    return tuple(pins), binding, bootstrap, polls[-1]["data"]["after"]


def verify(root, pins, binding, bootstrap, *, b2=True):
    from b2_collector import schema
    from jsonschema import Draft202012Validator

    validator = Draft202012Validator(schema()["properties"]["ledger"]["items"])
    return verify_collector_segments(root, pins, binding, bootstrap, validator.is_valid,
                                     lambda i, d, rows: b2 and existing_b2(d, rows))


def test_existing_b2_accepts_two_segments_and_preserves_offsets(tmp_path):
    pins, binding, bootstrap, after = segmented(tmp_path)
    result = verify(tmp_path, pins, binding, bootstrap)
    assert result.head_sha256 == pins[-1] and result.segments == 2
    assert {part: f.next_offset for part, f in result.frontiers.items()} == {
        (p["topic"], p["partition"]): p["position"] for p in after}


@pytest.mark.parametrize(("mutation", "code"), [
    ("skip", "CONTINUATION_OFFSET_OR_OWNERSHIP"), ("owner", "CONTINUATION_OFFSET_OR_OWNERSHIP"),
    ("replay", "CONTINUATION_OVERLAPPING_SEGMENTS"), ("link", "CONTINUATION_DESCRIPTOR"),
])
def test_cross_segment_loss_or_substitution_fails_closed(tmp_path, mutation, code):
    pins, binding, bootstrap, _ = segmented(tmp_path, mutation)
    with pytest.raises(AssemblyError, match=code):
        verify(tmp_path, pins, binding, bootstrap)


def test_b2_rejection_and_tamper_do_not_advance_offsets(tmp_path):
    pins, binding, bootstrap, _ = segmented(tmp_path)
    with pytest.raises(AssemblyError, match="CONTINUATION_B2_REJECTED"):
        verify(tmp_path, pins, binding, bootstrap, b2=False)
    path = tmp_path / "segment-0002" / "native" / "poll-000001" / "000001.json"
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(AssemblyError, match="LOCAL_NATIVE_MASTER_CHANGED"):
        verify(tmp_path, pins, binding, bootstrap)


def test_quiescent_checkpoint_alone_is_not_a_final_chain(tmp_path):
    pins, binding, bootstrap, _ = segmented(tmp_path)
    with pytest.raises(AssemblyError, match="CONTINUATION_FINAL_SEAL"):
        verify(tmp_path, pins[:1], binding, bootstrap)


def test_http_pending_offsets_across_verified_segments(tmp_path):
    pins, binding, bootstrap, _ = segmented(tmp_path, "pending")
    result = verify(tmp_path, pins, binding, bootstrap)
    assert result.http_backlog.keys() == bootstrap.keys()
    for partition, progress in result.http_backlog.items():
        assert progress.samples == 2
        assert progress.first_known_at < progress.last_known_at
        assert (progress.first_pending_offsets, progress.last_pending_offsets, progress.peak_pending_offsets) == (5, 7, 7)
        assert progress.delivered_offsets == result.frontiers[partition].next_offset - bootstrap[partition].next_offset


def test_http_broker_end_retreat_fails_closed(tmp_path):
    pins, binding, bootstrap, _ = segmented(tmp_path, "truncated")
    with pytest.raises(AssemblyError, match="HTTP_BROKER_END_REVERSED"):
        verify(tmp_path, pins, binding, bootstrap)
