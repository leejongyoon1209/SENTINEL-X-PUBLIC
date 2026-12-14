"""Opt-in projection of actual local Java emission into LOCAL-ASOF-01.

No new authority: caller must admit exact fresh bindings/pins and run existing
P1/P2/B1/B2 and raw intake. Runtime policy remains an unapproved lab draft.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import re
import stat
from typing import Any
from uuid import UUID

from .canonical import canonical_bytes, canonical_sha256, format_utc, parse_utc
from .constants import Availability
from .journal_segments import no_links
from .local_asof_coverage import (
    VERSION,
    ZERO,
    LocalAdmission,
    LocalAsOfCoverage,
    event_document,
    slot_document,
)
from .reduction import ReconciledCoverage, ReductionSlot
from .resource_cadence import cadence_anchor, completed_grid_valid, GRID_MODE, GRID_SCHEDULE
from .local_asof_grid_coverage import GridLocalAsOfCoverage
from .sealed import digest, object_json, require
from .telemetry import CanonicalTelemetryEvent, _schema_validator
from .time_contract import OpportunityTimes

NATIVE_VERSION = "local-native-facts-v1"


@dataclass(frozen=True)
class NativeEmission:
    frames: tuple[dict[str, Any], ...]
    sealed_at: str
    closure_sha256: str
    snapshot_sha256: str


def read_emission(
    root: Path,
    pins: dict[str, str],
    expected_binding: dict[str, Any],
    validate_native: Callable[[dict[str, Any]], bool],
    *,
    native_root: Path,
    finite_polls: bool = False,
    validate_finite_b2: Callable[[str, list[dict[str, Any]]], bool] | None = None,
) -> NativeEmission:
    """Read one small fresh sidecar, never existing Scope C or a mutable live tail."""
    no_links(root)
    no_links(native_root)
    require(native_root.is_dir(), "LOCAL_NATIVE_MASTER_MISSING")
    require(1 < len(pins) <= 4097 and "seal.json" in pins, "LOCAL_NATIVE_INPUT_LIMIT")
    require({p.name for p in root.iterdir()} == set(pins), "LOCAL_NATIVE_FILE_SET")
    raw: dict[str, bytes] = {}
    total = 0
    for name, pin in pins.items():
        require(
            name == "seal.json"
            or (len(name) == 11 and name[:6].isdigit() and name.endswith(".json")),
            "LOCAL_NATIVE_NAME",
        )
        path = root / name
        info = no_links(path)
        file_limit = 512 * 1024 if name == "seal.json" else 16384
        require(info is not None and stat.S_ISREG(info.st_mode) and info.st_size <= file_limit,
                "LOCAL_NATIVE_FILE_LIMIT")
        with path.open("rb") as stream:
            value = stream.read(file_limit + 1)
        require(len(value) <= file_limit, "LOCAL_NATIVE_FILE_LIMIT")
        total += len(value)
        require(total <= 9 * 1024 * 1024 and digest(value) == pin, "LOCAL_NATIVE_HASH_OR_LIMIT")
        raw[name] = value
    seal = object_json(raw.pop("seal.json"))
    require(
        seal["version"] == NATIVE_VERSION
        and seal["binding"] == expected_binding
        and seal["files"] == {n: digest(v) for n, v in raw.items()}
        and type(seal["count"]) is int
        and seal["count"] == len(raw),
        "LOCAL_NATIVE_SEAL",
    )
    previous = ZERO
    # Explicit opt-in: legacy single-incarnation readers never silently accept a child stream.
    decoded = {name: object_json(value) for name, value in raw.items()}
    closed = [frame for frame in decoded.values() if frame.get("kind") == "POLL_B2"]
    require(finite_polls or not closed, "LOCAL_NATIVE_FINITE_OPT_IN_REQUIRED")
    masters: dict[str, tuple[str, str]] = {}
    directories: dict[str, set[str]] = {}
    if finite_polls:
        require(
            expected_binding["role"] == "COLLECTOR"
            and bool(closed)
            and validate_finite_b2 is not None,
            "LOCAL_NATIVE_FINITE_VALIDATOR_REQUIRED",
        )
        for f in closed:
            d = f["data"]
            require(d.get("phase") != "FAILED", "LOCAL_NATIVE_POLL_FAILED")
            if d["phase"] != "CLOSED":
                continue
            directory = d["native_directory"]
            require(
                re.fullmatch(r"poll-[0-9]{6}", directory) is not None, "LOCAL_NATIVE_POLL_DIRECTORY"
            )
            require(directory not in directories, "LOCAL_NATIVE_POLL_DUPLICATE")
            directories[directory] = set(d["native_files"])
            for name, h in d["native_files"].items():
                require(
                    re.fullmatch(r"[0-9]{6}\.json", name) is not None and h not in masters,
                    "LOCAL_NATIVE_POLL_FILE",
                )
                masters[h] = (directory, name)
        require(0 < len(masters) <= 4096, "LOCAL_NATIVE_POLL_ROW_LIMIT")
    per_directory: dict[str, int] = {}
    identities: dict[str, str] = {}
    frames = []
    last = None
    native_sequence = 0
    native_incarnations: set[str] = set()
    for i in range(1, len(raw) + 1):
        name = f"{i:06}.json"
        value = raw[name]
        require(len(value) <= 16384, "LOCAL_NATIVE_ROW_LIMIT")
        frame = decoded[name]
        require(
            frame["version"] == NATIVE_VERSION
            and frame["binding"] == expected_binding
            and type(frame["sequence"]) is int
            and frame["sequence"] == i
            and frame["previous"] == previous,
            "LOCAL_NATIVE_CHAIN",
        )
        known = parse_utc(frame["known_at"])
        require(last is None or last <= known, "LOCAL_NATIVE_CLOCK")
        require(known <= parse_utc(seal["sealed_at"]), "LOCAL_NATIVE_SEAL_TIME")
        if frame["kind"] == "POLL":
            UUID(frame["data"]["consumer_id"])
            require(
                parse_utc(frame["data"]["started_at"]) <= known
                and 0 < len(frame["data"]["positions"]) <= 64,
                "LOCAL_NATIVE_POLL_TIME",
            )
        if frame["kind"] == "NATIVE":
            original = base64.b64decode(frame["data"]["original_base64"], validate=True)
            require(
                len(original) <= 8192 and digest(original) == frame["data"]["original_sha256"],
                "LOCAL_NATIVE_ORIGINAL_HASH",
            )
            native = object_json(original)
            require(validate_native(native), "LOCAL_NATIVE_EXISTING_VALIDATOR")
            native_sequence += 1
            if finite_polls:
                require(digest(original) in masters, "LOCAL_NATIVE_POLL_UNCLOSED_ROW")
                directory, name = masters[digest(original)]
                per_directory[directory] = per_directory.get(directory, 0) + 1
                require(
                    native["sequence"] == per_directory[directory]
                    and name == f"{per_directory[directory]:06}.json",
                    "LOCAL_NATIVE_ORIGINAL_SEQUENCE",
                )
                identities.setdefault(directory, native["ledger_id"])
                require(
                    identities[directory] == native["ledger_id"], "LOCAL_NATIVE_INCARNATION_CHANGED"
                )
                master = native_root / directory / name
                frame["_poll_directory"] = directory
            else:
                require(native["sequence"] == native_sequence, "LOCAL_NATIVE_ORIGINAL_SEQUENCE")
                master = native_root / f"{native_sequence:06}.json"
            info = no_links(master)
            require(info is not None and stat.S_ISREG(info.st_mode) and info.st_size <= 8192,
                    "LOCAL_NATIVE_MASTER_CHANGED")
            with master.open("rb") as stream:
                require(stream.read(8193) == original, "LOCAL_NATIVE_MASTER_CHANGED")
            require(
                native["scope_sha256"] == expected_binding["scope"]
                and native.get("run_id", native.get("collection_run_id"))
                == expected_binding["runId"],
                "LOCAL_NATIVE_ORIGINAL_SCOPE",
            )
            require(
                parse_utc(native["at"]) <= parse_utc(frame["data"]["native_durable_at"]) <= known,
                "LOCAL_NATIVE_DURABLE_TIME",
            )
            identity = native.get("ledger_id", native.get("observer_epoch"))
            if identity is not None:
                native_incarnations.add(identity)
                require(
                    finite_polls or len(native_incarnations) == 1,
                    "LOCAL_NATIVE_INCARNATION_CHANGED",
                )
            epoch_maps = native.get("data", {}).get(
                "epochs", native.get("data", {}).get("source_epochs", {})
            )
            if "source_epoch" in native:
                epoch_maps = {**epoch_maps, "SOURCE": native["source_epoch"]}
            for purpose, epoch in epoch_maps.items():
                require(
                    purpose in expected_binding["epochs"]
                    and (
                        epoch is None
                        or expected_binding["epochs"][purpose]
                        == epoch["key_version"] + ":" + epoch["key_epoch"]
                    ),
                    "LOCAL_NATIVE_EPOCH",
                )
            frame["native"] = native
        frame["_row_sha256"] = digest(value)
        frames.append(frame)
        previous, last = digest(value), known
    require(previous == seal["head"], "LOCAL_NATIVE_HEAD")
    if finite_polls:
        require(
            len(set(identities.values())) == len(directories), "LOCAL_NATIVE_INCARNATION_CHANGED"
        )
        require(
            {p.name for p in native_root.iterdir()} == set(directories), "LOCAL_NATIVE_MASTER_SET"
        )
        for directory, names in directories.items():
            no_links(native_root / directory)
            require(
                {p.name for p in (native_root / directory).iterdir()} == names
                and per_directory.get(directory) == len(names),
                "LOCAL_NATIVE_MASTER_SET",
            )
        _finite_poll_structure(frames)
        assert validate_finite_b2 is not None
        for directory in directories:
            accepted = validate_finite_b2(
                directory, [f["native"] for f in frames if f.get("_poll_directory") == directory]
            )
            require(type(accepted) is bool, "LOCAL_NATIVE_EXISTING_B2_RESULT")
            # A genuine negative B2 result remains unavailable, never a passing proof.
            for f in frames:
                if f.get("_poll_directory") == directory:
                    f["_b2_accepted"] = accepted
    else:
        require(
            {p.name for p in native_root.iterdir()}
            == {f"{i:06}.json" for i in range(1, native_sequence + 1)},
            "LOCAL_NATIVE_MASTER_SET",
        )
    return NativeEmission(
        tuple(frames), seal["sealed_at"], canonical_sha256(pins), canonical_sha256(frames)
    )


def _finite_poll_structure(frames: list[dict[str, Any]]) -> None:
    """Composition checks for original v1 children, not a replacement B2/P2 verifier."""
    groups: dict[str, list[dict[str, Any]]] = {}
    cursors: dict[tuple[str, int], int] = {}
    owners: dict[tuple[str, int], tuple[str, str]] = {}
    delivery_count = 0
    for f in frames:
        if f["kind"] == "POLL_B2":
            d = f["data"]
            require(
                d["version"] == "local-finite-poll-b2-v1"
                and d["phase"] in {"STARTED", "RETURNED", "CLOSED"},
                "LOCAL_NATIVE_POLL_PHASE",
            )
            groups.setdefault(d["poll_id"], []).append(f)
    require(bool(groups), "LOCAL_NATIVE_POLL_MISSING")
    for i, (key, group) in enumerate(groups.items(), 1):
        require(
            key == f"poll-{i:06}"
            and [f["data"]["phase"] for f in group] == ["STARTED", "RETURNED", "CLOSED"],
            "LOCAL_NATIVE_POLL_INCOMPLETE",
        )
        start, returned, closure = group
        a, b, c = (f["data"] for f in group)
        require(a["native_directory"] == key, "LOCAL_NATIVE_POLL_DIRECTORY")
        require(
            all(
                a[n] == d[n]
                for d in (b, c)
                for n in (
                    "poll_id",
                    "consumer_id",
                    "ownership",
                    "native_directory",
                    "before",
                    "started_at",
                )
            )
            and b["after"] == c["after"]
            and c["commit"] == "UNVERIFIED",
            "LOCAL_NATIVE_POLL_BINDING",
        )
        require(
            parse_utc(a["started_at"]) <= parse_utc(start["known_at"]), "LOCAL_NATIVE_POLL_TIME"
        )
        native = [f for f in frames if f.get("_poll_directory") == a["native_directory"]]
        require(
            bool(native)
            and start["sequence"] < native[0]["sequence"] < returned["sequence"]
            and max(f["sequence"] for f in native) < closure["sequence"],
            "LOCAL_NATIVE_POLL_ORDER",
        )
        polls = [f for f in frames if f["kind"] == "POLL" and f["data"].get("poll_id") == key]
        require(
            len(polls) == 1 and returned["sequence"] < polls[0]["sequence"] < closure["sequence"],
            "LOCAL_NATIVE_POLL_RECEIPT",
        )
        poll = polls[0]["data"]
        require(
            poll["consumer_id"] == a["consumer_id"] and poll["started_at"] == a["started_at"],
            "LOCAL_NATIVE_POLL_BINDING",
        )
        before = {(p["topic"], p["partition"]): p["position"] for p in a["before"]}
        after = {(p["topic"], p["partition"]): p["position"] for p in b["after"]}
        require(
            before.keys() == after.keys() and len(before) == len(a["before"]) == len(b["after"]),
            "LOCAL_NATIVE_POLL_PARTITIONS",
        )
        require(
            {(p["topic"], p["partition"]): p["position"] for p in poll["positions"]} == after,
            "LOCAL_NATIVE_POLL_POSITION",
        )
        enrollment = [f["native"] for f in native if f["native"].get("phase") == "ENROLLED"]
        require(
            len(enrollment) == 1
            and {
                (p["topic"], p["partition"]): (p["start"], p["end_exclusive"])
                for p in enrollment[0]["intervals"]
            }
            == {p: (v, after[p]) for p, v in before.items()},
            "LOCAL_NATIVE_POLL_INTERVALS",
        )
        received = poll["received"]
        deliveries = [f["native"] for f in native if f["native"].get("phase") == "DELIVERY"]
        delivery_count += len(deliveries)
        require(
            delivery_count <= 1024 and len(received) == b["received_count"] == len(deliveries),
            "LOCAL_NATIVE_POLL_ACCOUNTING",
        )
        require(
            sorted((r["topic"], r["partition"], r["offset"], r["raw_sha256"]) for r in received)
            == sorted(
                (r["topic"], r["partition"], r["offset"], r["received_bytes_sha256"])
                for r in deliveries
            ),
            "LOCAL_NATIVE_POLL_WIRE",
        )
        for p, v in before.items():
            require(
                type(v) is int and type(after[p]) is int and 0 <= v <= after[p],
                "LOCAL_NATIVE_POLL_RANGE",
            )
            require(p not in cursors or cursors[p] == v, "LOCAL_NATIVE_POLL_CONTINUITY")
            owner = a["consumer_id"], a["ownership"]
            require(p not in owners or owners[p] == owner, "LOCAL_NATIVE_POLL_OWNERSHIP")
            offsets = sorted(r["offset"] for r in received if (r["topic"], r["partition"]) == p)
            require(
                after[p] - v <= 1024 and offsets == list(range(v, after[p])),
                "LOCAL_NATIVE_POLL_GAP",
            )
            cursors[p], owners[p] = after[p], owner
        service = c.get("service_accounting")
        if service is not None:
            require(
                service
                == {
                    "version": "local-service-accounting-v1",
                    "source": "SYSTEM_RESOURCE",
                    "view": "SERVICE",
                    "service": closure["binding"]["service"],
                    "basis": "ORIGINAL_FINITE_LEDGER_SEAL",
                    "store_records": [
                        f["native"]["record_ref"]
                        for f in native
                        if f["native"].get("phase") == "STORE_DURABLE"
                    ],
                },
                "LOCAL_SERVICE_CLOSURE",
            )
            require(
                all(p[0] == "sentinel.telemetry.v2.system-resource" for p in before),
                "LOCAL_SERVICE_TOPIC",
            )
            for delivery in deliveries:
                chain = [
                    f["native"]
                    for f in native
                    if f["native"].get("delivery_ref") == delivery["delivery_ref"]
                ]
                require(
                    [n["phase"] for n in chain]
                    == ["DELIVERY", "STORE_INTENT", "STORE_DURABLE", "ACK_INTENT", "ACK_RETURNED"]
                    and delivery["telemetry_source"] == "SYSTEM_RESOURCE"
                    and delivery["data"]["tenant_applicability"] == "UNRESOLVED",
                    "LOCAL_SERVICE_DISPOSITION",
                )
                proof = chain[2]["data"]
                require(
                    proof["native_outcome"] in {"ACCEPTED", "DUPLICATE"}
                    and proof["telemetry_source"] == "SYSTEM_RESOURCE"
                    and proof["collection_run_id"] == closure["binding"]["runId"]
                    and proof["schema_bundle_sha256"] == delivery["schema_bundle_sha256"]
                    and chain[3]["data"]["next_offset"] == delivery["offset"] + 1
                    and all(
                        all(
                            n[k] == delivery[k]
                            for k in (
                                "topic",
                                "partition",
                                "offset",
                                "delivery_sequence",
                                "received_bytes_sha256",
                                "event_id",
                                "telemetry_source",
                                "header_run_id",
                            )
                        )
                        for n in chain
                    )
                    and (proof["topic"], proof["partition"], proof["event_id"])
                    == (
                        delivery["topic"],
                        delivery["partition"],
                        delivery["event_id"],
                    )
                    and (
                        proof["offset"] == delivery["offset"]
                        if proof["native_outcome"] == "ACCEPTED"
                        else proof["offset"] <= delivery["offset"]
                    ),
                    "LOCAL_SERVICE_STORE",
                )
            require(len(native) == 1 + 5 * len(deliveries), "LOCAL_SERVICE_UNRESOLVED")
            for f in native:
                f["_service_accounted"] = True


def _sampler_data(
    eligible: list[dict[str, Any]],
    s: ReductionSlot,
    admission: LocalAdmission,
    events: dict[str, tuple[dict[str, Any], str, dict[str, Any]]],
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    facts = [f for f in eligible if f["kind"] == "SCHEDULER"]
    if not facts:
        return None
    require(
        all(
            f["source"] == "SYSTEM_RESOURCE"
            and f["view"] == "SERVICE"
            and f["data"]["version"] in {"local-resource-schedule-v1", "local-resource-schedule-v2"}
            and f["data"]["schedule"] == admission.sampler_schedule
            for f in facts
        ),
        "LOCAL_SCHEDULER_BINDING",
    )
    anchors = [cadence_anchor(f["data"]) for f in facts]
    require(len(set(anchors)) == 1, "LOCAL_SCHEDULER_CADENCE_BINDING")
    grid_anchor = anchors[0]
    instances = {f["data"]["instance_id"] for f in facts}
    owners = {f["data"]["scheduler_id"] for f in facts}
    require(len(instances) == len(owners) == 1, "LOCAL_SCHEDULER_INSTANCE_OR_OWNER")
    require(
        all(d["correlation"]["instance_id"] in instances for d, _, _ in events.values()),
        "LOCAL_SERVICE_INSTANCE",
    )
    if not any(
        f["data"]["phase"] == "REGISTERED" and parse_utc(f["known_at"]) <= s.start for f in facts
    ):
        return None
    if any(
        f["data"]["phase"] in {"FAILED", "STOPPED"} and parse_utc(f["known_at"]) < s.end
        for f in facts
    ):
        return None
    complete = [f for f in facts if f["data"]["phase"] == "COMPLETED"]
    materials = {}
    for f in eligible:
        if f["kind"] == "MATERIAL" and f["source"] == "SYSTEM_RESOURCE":
            original = object_json(base64.b64decode(f["data"]["original_base64"], validate=True))
            materials[original["event_id"]] = original
    for f in complete:
        d = f["data"]
        if grid_anchor is not None:
            require(completed_grid_valid(d, grid_anchor), "LOCAL_SCHEDULER_GRID_SEQUENCE")
        seq = d["invocation"]
        related = [
            x
            for x in facts
            if x["data"]["invocation"] == seq and x["data"]["phase"] != "REGISTERED"
        ]
        require(
            [x["data"]["phase"] for x in related]
            == ["PLANNED", "STARTED", "BODY_RETURNED", "COMPLETED"],
            "LOCAL_SCHEDULER_PHASE_ORDER",
        )
        require(
            parse_utc(d["due_at"])
            <= parse_utc(d["started_at"])
            <= parse_utc(d.get("sample_end", d["body_returned_at"]))
            <= parse_utc(d["body_returned_at"])
            <= parse_utc(d["completed_at"])
            <= parse_utc(f["known_at"]),
            "LOCAL_SCHEDULER_TIME_OR_SEQUENCE",
        )
        if d["outcome"] in {"OBSERVED", "PARTIAL"}:
            require(
                d.get("event_id") in materials
                and materials[d["event_id"]]["event_time"] == format_utc(parse_utc(d["sample_end"]))
                and materials[d["event_id"]]["correlation"]["instance_id"] in instances,
                "LOCAL_SCHEDULER_ORIGINAL_EVENT",
            )
    previous = [f for f in complete if parse_utc(f["data"]["completed_at"]) < s.start]
    if not previous:
        return None
    anchor = previous[-1]
    last = anchor
    ops = []
    for f in complete:
        d = f["data"]
        due = parse_utc(d["due_at"])
        if not s.start <= due < s.end:
            continue
        seq = d["invocation"]
        related = [x for x in facts if x["data"]["invocation"] == seq]
        phases = [x["data"]["phase"] for x in related if x["data"]["phase"] != "REGISTERED"]
        require(
            phases == ["PLANNED", "STARTED", "BODY_RETURNED", "COMPLETED"],
            "LOCAL_SCHEDULER_PHASE_ORDER",
        )
        started = next(x for x in related if x["data"]["phase"] == "STARTED")
        require(
            d["due_at"] == last["data"]["next_due"]
            and seq == last["data"]["invocation"] + 1
            and parse_utc(d["due_at"])
            <= parse_utc(d["started_at"])
            <= parse_utc(d.get("sample_end", d["body_returned_at"]))
            <= parse_utc(d["body_returned_at"])
            <= parse_utc(d["completed_at"])
            <= parse_utc(f["known_at"])
            and started["data"]["started_at"] == d["started_at"],
            "LOCAL_SCHEDULER_TIME_OR_SEQUENCE",
        )
        if d["outcome"] not in {"OBSERVED", "PARTIAL"} or d.get("event_id") not in events:
            return None
        event, eh, _ = events[d["event_id"]]
        require(
            parse_utc(event["event_time"]) == parse_utc(d["sample_end"]), "LOCAL_SCHEDULER_EVENT"
        )
        ops.append(
            {
                "sequence": seq,
                "due_at": format_utc(due),
                "finished_at": event["event_time"],
                "completed_at": format_utc(parse_utc(d["completed_at"])),
                "known_at": format_utc(parse_utc(f["known_at"])),
                "outcome": "OBSERVED",
                "event_hash": eh,
                "native_ref": f["_row_sha256"],
            }
        )
        last = f
    pending = [
        f
        for f in facts
        if f["data"]["phase"] == "PLANNED"
        and s.start <= parse_utc(f["data"]["due_at"]) < s.end
        and not any(c["data"]["invocation"] == f["data"]["invocation"] for c in complete)
    ]
    if pending or not ops:
        return None
    cadence = {} if grid_anchor is None else {
        "cadence_mode": GRID_MODE,
        "cadence_anchor_at": format_utc(grid_anchor),
        "previous_due_at": format_utc(parse_utc(anchor["data"]["due_at"])),
    }
    return {
        "schedule": admission.sampler_schedule,
        "cadence_seconds": 10,
        "previous_completed_at": format_utc(parse_utc(anchor["data"]["completed_at"])),
        "next_due": format_utc(parse_utc(last["data"]["next_due"])),
        "opportunities": ops,
        "native_ref": canonical_sha256([f["_row_sha256"] for f in facts]),
        **cadence,
    }, last


def project_local_coverage(
    producer_emission: NativeEmission,
    collector_emission: NativeEmission,
    *,
    admission: LocalAdmission,
    admission_sha256: str,
    slots: tuple[ReductionSlot, ...],
    schema_dir: Path,
    decision_time: datetime,
) -> Callable[[ReductionSlot], ReconciledCoverage] | None:
    """Only original known-at facts; no counters/scenario plan -> empty shortcut.

    SYSTEM_RESOURCE body-return/next-due alone never supplies a SAMPLER witness.
    Only the explicit actual scheduler + SERVICE accounting port may supply one.
    """
    require(admission.sha256() == admission_sha256, "LOCAL_NATIVE_POLICY_PIN")
    require(
        isinstance(producer_emission, NativeEmission)
        and isinstance(collector_emission, NativeEmission),
        "LOCAL_NATIVE_UNVERIFIED_INPUT",
    )
    require(
        canonical_sha256(producer_emission.frames) == producer_emission.snapshot_sha256
        and canonical_sha256(collector_emission.frames) == collector_emission.snapshot_sha256,
        "LOCAL_NATIVE_SNAPSHOT_CHANGED",
    )
    producer, collector = producer_emission.frames, collector_emission.frames
    times = OpportunityTimes.from_decision_time(decision_time)
    for s in slots:
        resource = s.source == "SYSTEM_RESOURCE"
        require(
            s.source in dict(admission.capabilities)
            and s.scope == admission.scope
            and s.account_epoch == admission.account_epoch
            and s.applicability == dict(admission.capabilities)[s.source]
            and (s.view.value, s.tenant, s.view_entity_key)
            == (
                ("SERVICE", None, admission.service)
                if resource
                else ("TENANT", admission.tenant, None)
            ),
            "LOCAL_NATIVE_SLOT_SCOPE",
        )
        target = s.start == times.target_start and s.end == times.target_end
        require(
            (target and s.cutoff == times.score_available_time)
            or (
                s.start in times.context_bucket_starts()
                and s.end == s.start + (times.target_end - times.target_start)
                and s.cutoff == times.decision_time
            ),
            "LOCAL_NATIVE_SLOT_TIME",
        )
        available = times.target_event_available if target else times.context_event_available
        require(
            all(available(e.event_time, e.ingest_time) for e in s.events), "LOCAL_NATIVE_SLOT_ASOF"
        )
    for role, frames, writer in (
        ("PRODUCER", producer, admission.producer),
        ("COLLECTOR", collector, admission.collector),
    ):
        require(bool(frames), "LOCAL_NATIVE_MISSING_ROLE")
        b = frames[0]["binding"]
        require(
            b["role"] == role
            and b["runId"] == admission.run_id
            and b["scope"] == admission.scope
            and b["tenant"] == admission.tenant
            and b["writer"] == writer
            and b["clock"] == admission.clock
            and b["service"] == admission.service
            and b["epochs"]["ACCOUNT"] == ":".join(admission.account_epoch),
            "LOCAL_NATIVE_POLICY_BINDING",
        )
    rows: list[dict[str, Any]] = []
    known_failures: dict[str, ReconciledCoverage] = {}

    def add(s: ReductionSlot, role: str, data: dict[str, Any], frame: dict[str, Any]) -> None:
        rows.append(
            {
                "sequence": 0,
                "previous": ZERO,
                "writer": admission.collector
                if role in {"COLLECTOR", "EVENT"}
                else admission.producer,
                "clock": admission.clock,
                "captured_at": frame["known_at"],
                "known_at": frame["known_at"],
                "slot": slot_document(s),
                "kind": role,
                "data": data,
            }
        )

    # Intake using the existing canonical schema and immutable first-ingest bytes.
    stored = []
    validator = _schema_validator(schema_dir)
    for f in collector:
        if f["kind"] != "STORED":
            continue
        original = base64.b64decode(f["data"]["canonical_base64"], validate=True)
        d = object_json(original)
        require(
            canonical_bytes(d) + b"\n" == original and validator.is_valid(d),
            "LOCAL_NATIVE_CANONICAL",
        )
        e = CanonicalTelemetryEvent(
            d["collection_run_id"],
            d["telemetry_source"],
            d["event_id"],
            parse_utc(d["event_time"]),
            parse_utc(d["ingest_time"]),
            d["availability"],
            d["correlation"],
            d["source_payload"],
            d["source_payload_sha256"],
        )
        require(
            e.collection_run_id == admission.run_id
            and e.ingest_time <= parse_utc(f["data"]["durable_at"]) <= parse_utc(f["known_at"])
            and f["data"]["durable_basis"] == "PRODUCTION_STORE_RETURN_UPPER_BOUND",
            "LOCAL_NATIVE_INGEST",
        )
        if e.telemetry_source == "SYSTEM_RESOURCE":
            require(
                d["correlation"]["tenant_id"] is None
                and d["correlation"]["service_id"] == admission.service,
                "LOCAL_SERVICE_SCOPE",
            )
            proofs = [
                n["native"]["data"]
                for n in collector
                if n.get("_service_accounted")
                and n["native"].get("phase") == "STORE_DURABLE"
                and n["native"].get("event_id") == e.event_id
            ]
            for proof in proofs:
                require(
                    proof["file_sha256"] == digest(original)
                    and proof["source_payload_sha256"] == d["source_payload_sha256"]
                    and proof["event_time"] == d["event_time"]
                    and proof["ingest_time"] == d["ingest_time"]
                    and proof["epochs"]["INSTANCE"]["key_version"]
                    + ":"
                    + proof["epochs"]["INSTANCE"]["key_epoch"]
                    == f["binding"]["epochs"]["INSTANCE"],
                    "LOCAL_SERVICE_CANONICAL_BINDING",
                )
        stored.append((f, e))

    for s in slots:
        resource = s.source == "SYSTEM_RESOURCE"
        eligible_p = [f for f in producer if parse_utc(f["known_at"]) <= s.cutoff]
        eligible_c = [f for f in collector if parse_utc(f["known_at"]) <= s.cutoff]
        originals: dict[str, tuple[dict[str, Any], dict[str, Any], str]] = {}
        for f in eligible_p:
            if f["kind"] == "MATERIAL" and f["source"] == s.source:
                raw = base64.b64decode(f["data"]["original_base64"], validate=True)
                d = object_json(raw)
                require(d["telemetry_source"] == s.source, "LOCAL_NATIVE_MATERIAL_SOURCE")
                key = d["event_id"]
                require(
                    key not in originals or originals[key][0] == d, "LOCAL_NATIVE_SOURCE_CONFLICT"
                )
                originals.setdefault(key, (d, f, digest(raw)))
        events: dict[str, tuple[dict[str, Any], str, dict[str, Any]]] = {}
        for f, e in stored:
            if (
                e.telemetry_source != s.source
                or not s.start <= e.event_time < s.end
                or parse_utc(f["known_at"]) > s.cutoff
            ):
                continue
            d = event_document(e)
            if resource:
                require(
                    d["correlation"]["tenant_id"] is None
                    and d["correlation"]["service_id"] == admission.service,
                    "LOCAL_SERVICE_SCOPE",
                )
            h = canonical_sha256(d)
            require(
                e.event_id not in events or events[e.event_id][0] == d,
                "LOCAL_NATIVE_CANONICAL_CONFLICT",
            )
            if e.event_id not in events:
                events[e.event_id] = (d, h, f)
                if e.availability == "OBSERVED":
                    add(s, "EVENT", d, f)
        inventory = {h for _, h, _ in events.values()}
        failed_events = {
            key: d for key, (d, _, _) in events.items() if d["availability"] == "FAILED_COLLECTION"
        }
        if failed_events:
            proven = all(
                key in originals
                and canonical_sha256(originals[key][0]) == d["source_payload_sha256"]
                and any(
                    f["kind"] == "NATIVE"
                    and f["native"].get("event_id") == key
                    and f["native"].get("received_bytes_sha256") == originals[key][2]
                    for f in eligible_c
                )
                for key, d in failed_events.items()
            )
            proven &= {canonical_sha256(event_document(e)) for e in s.events} == inventory
            if proven:
                known_failures[s.binding()] = ReconciledCoverage(
                    s.binding(),
                    s.identities(),
                    Availability.FAILED_COLLECTION,
                    canonical_sha256(
                        {
                            "producer": producer_emission.closure_sha256,
                            "collector": collector_emission.closure_sha256,
                            "failed_event_hashes": sorted(
                                canonical_sha256(d) for d in failed_events.values()
                            ),
                        }
                    ),
                )
            continue  # Never relabel a failed canonical original as an OBSERVED EVENT.
        if resource:
            support = _sampler_data(eligible_p, s, admission, events)
            if support is not None:
                add(s, "SAMPLER", support[0], support[1])
        for role, eligible in (("PRODUCER", eligible_p), ("COLLECTOR", eligible_c)):
            native = [f for f in eligible if f["kind"] == "NATIVE"]
            if role == "PRODUCER":
                active = [
                    f
                    for f in eligible
                    if f["source"] == s.source
                    and f["kind"] == "ACTIVATED"
                    and parse_utc(f["known_at"]) <= s.start
                ]
                checkpoints = [
                    f
                    for f in eligible
                    if f["kind"] == "CHECKPOINT" and parse_utc(f["known_at"]) >= s.end
                ]
            else:
                topic = "sentinel.telemetry.v2." + s.source.lower().replace("_", "-")
                polls = [
                    f
                    for f in eligible
                    if f["kind"] == "POLL"
                    and any(p["topic"] == topic for p in f["data"]["positions"])
                ]
                active = [f for f in polls if parse_utc(f["known_at"]) <= s.start]
                checkpoints = [f for f in polls if parse_utc(f["known_at"]) >= s.end]
                finite = any(f["kind"] == "POLL_B2" for f in collector)
                if finite:
                    # Observe AND close by cutoff; closure time is not a new broker observation.
                    checkpoints = []
                    for closure in eligible:
                        if closure["kind"] != "POLL_B2" or closure["data"]["phase"] != "CLOSED":
                            continue
                        matching = [
                            p
                            for p in polls
                            if p["data"].get("poll_id") == closure["data"]["poll_id"]
                            and parse_utc(p["known_at"]) >= s.end
                        ]
                        if matching:
                            checkpoints.append(
                                {**closure, "data": {**matching[0]["data"], **closure["data"]}}
                            )
            if not active or not checkpoints:
                continue  # no fabricated status or empty witness
            checkpoint = checkpoints[-1]
            before_checkpoint = [f for f in eligible if f["sequence"] <= checkpoint["sequence"]]
            native = [f for f in before_checkpoint if f["kind"] == "NATIVE"]
            if any(
                parse_utc(f["known_at"]) > parse_utc(checkpoint["known_at"])
                for _, _, f in events.values()
            ):
                continue
            interrupted = any(
                f["kind"] == "INTERRUPTED"
                and f["source"] == s.source
                and parse_utc(f["known_at"]) < s.end
                for f in before_checkpoint
            )
            failures = [
                f["known_at"]
                for f in before_checkpoint
                if f["source"] == s.source and f["kind"] in {"FAILED", "PERSISTENCE_FAILED"}
            ]
            if resource and role == "PRODUCER":
                failures += [
                    f["known_at"]
                    for f in before_checkpoint
                    if f["kind"] == "SCHEDULER" and f["data"]["phase"] == "FAILED"
                ]
                interrupted |= any(
                    f["kind"] == "SCHEDULER"
                    and f["data"]["phase"] == "STOPPED"
                    and parse_utc(f["known_at"]) < s.end
                    for f in before_checkpoint
                )
            for f in native:
                n = f["native"]
                relevant_topic = n.get(
                    "topic"
                ) == "sentinel.telemetry.v2." + s.source.lower().replace("_", "-")
                if (
                    n.get("kind") == "FENCE" or n.get("phase") == "REVOKED" and relevant_topic
                ) and parse_utc(n["at"]) < s.end:
                    interrupted = True
                if (
                    relevant_topic
                    and n.get("phase") == "STORE_DURABLE"
                    and n.get("data", {}).get("native_outcome") not in {"ACCEPTED", "DUPLICATE"}
                ):
                    interrupted = True
                if n.get("telemetry_source") != s.source:
                    continue
                fact_time = n.get("event_time") or n["at"]
                if parse_utc(fact_time) >= s.end:
                    continue
                if n.get("kind") == "LOSS" or n.get("transition") in {
                    "COLLECTION_FAILED",
                    "PERSISTENCE_FAILED",
                    "CLOCK_REJECTED",
                }:
                    failures.append(fact_time)
                interrupted |= n.get("phase") in {
                    "PROCESSING_UNKNOWN",
                    "ACK_UNKNOWN",
                    "REVOKED",
                } or n.get("transition") in {
                    "DEACTIVATED",
                    "OVERLAP_PREVENTED",
                    "PUBLICATION_UNKNOWN",
                }
                interrupted |= (
                    n.get("kind") == "SEND_OUTCOME"
                    and n.get("data", {}).get("outcome") == "UNKNOWN"
                )
                interrupted |= (
                    n.get("kind") in {"OUTBOX_TX", "SEND_TX", "HTTP_TX"}
                    and n.get("data", {}).get("update") != "COMMITTED"
                )
            pending = 0
            if role == "PRODUCER":
                for key, (d, original_frame, wire_hash) in originals.items():
                    if not s.start <= parse_utc(d["event_time"]) < s.end:
                        continue
                    if key not in events:
                        pending += 1
                        continue
                    if original_frame["sequence"] > checkpoint["sequence"]:
                        pending += 1
                    actual = events[key][0]
                    require(
                        canonical_sha256(d) == actual["source_payload_sha256"]
                        and d["payload"] == actual["source_payload"]
                        and d["correlation"] == actual["correlation"],
                        "LOCAL_NATIVE_SOURCE_HASH",
                    )
                    acknowledged = any(
                        f["native"].get("event_id") == key
                        and (
                            f["native"].get("kind") == "SEND_OUTCOME"
                            and f["native"].get("data", {}).get("outcome") == "ACK"
                            or f["native"].get("transition") == "PUBLICATION_RETURNED"
                        )
                        for f in native
                    )
                    pending += int(not acknowledged)
                    received_hashes = {
                        f["native"].get("received_bytes_sha256")
                        for f in eligible_c
                        if f["kind"] == "NATIVE" and f["native"].get("event_id") == key
                    }
                    require(wire_hash in received_hashes, "LOCAL_NATIVE_WIRE_BINDING")
                pending += sum(key not in originals for key in events)
            else:
                positions = [p for p in checkpoint["data"]["positions"] if p["topic"] == topic]
                owners = {
                    f["data"]["consumer_id"]
                    for f in polls
                    if f["sequence"] <= checkpoint["sequence"]
                }
                if len(owners) != 1:
                    continue  # overlapping/replaced consumer ownership cannot prove empty
                enrolled = [f["native"] for f in native if f["native"].get("phase") == "ENROLLED"]
                require(
                    (bool(enrolled) if finite else len(enrolled) == 1)
                    and {(p["topic"], p["partition"]) for p in positions}
                    == {
                        (p["topic"], p["partition"])
                        for enrollment in enrolled
                        for p in enrollment["intervals"]
                        if p["topic"] == topic
                    },
                    "LOCAL_NATIVE_ENROLLMENT",
                )
                pending += sum(p["position"] != p["end"] for p in positions)
                received = {
                    (v["topic"], v["partition"], v["offset"])
                    for f in before_checkpoint
                    if f["kind"] == "POLL"
                    for v in f["data"]["received"]
                    if v["topic"] == topic
                }
                acked = {
                    (f["native"]["topic"], f["native"]["partition"], f["native"]["offset"])
                    for f in native
                    if f["native"].get("phase") == "ACK_RETURNED"
                }
                pending += len(received - acked)
                if finite:
                    if any(
                        (
                            not f.get("_service_accounted", False)
                            if resource
                            else not f.get("_b2_accepted", False)
                        )
                        and any(p["topic"] == topic for p in f["native"].get("intervals", []))
                        for f in native
                        if f["native"].get("phase") == "ENROLLED"
                    ):
                        continue  # original B2 rejection is UNKNOWN, never a local override
                    boundaries = [
                        f["data"]
                        for f in before_checkpoint
                        if f["kind"] == "POLL_B2"
                        and any(p["topic"] == topic for p in f["data"].get("before", []))
                    ]
                    pending += len(
                        {b["poll_id"] for b in boundaries if b["phase"] == "STARTED"}
                        - {b["poll_id"] for b in boundaries if b["phase"] == "CLOSED"}
                    )
            failed = any(s.start <= parse_utc(t) < s.end for t in failures)
            interrupted |= any(parse_utc(t) < s.start for t in failures)
            attempts = [
                {
                    "sequence": i + 1,
                    "at": next(f["known_at"] for _, eh, f in events.values() if eh == h),
                    "outcome": "SUCCEEDED",
                    "event_hash": h,
                }
                for i, h in enumerate(sorted(inventory))
            ]
            if failed:
                attempts.append(
                    {
                        "sequence": len(attempts) + 1,
                        "at": next(t for t in failures if s.start <= parse_utc(t) < s.end),
                        "outcome": "FAILED",
                        "event_hash": None,
                    }
                )
            for attempt in attempts:
                if role == "PRODUCER" and attempt["event_hash"] is not None:
                    event_id = next(
                        key for key, (_, h, _) in events.items() if h == attempt["event_hash"]
                    )
                    if event_id in originals:
                        attempt["at"] = originals[event_id][1]["known_at"]
            state = "FAILED" if failed else "INTERRUPTED" if interrupted else "ACTIVE"
            add(
                s,
                role,
                {
                    "state": state,
                    "through": format_utc(s.end),
                    "inventory": sorted(inventory),
                    "pending": pending,
                    "gaps": [],
                    "attempts": attempts,
                    "native_ref": canonical_sha256(
                        {
                            "row": checkpoint["_row_sha256"],
                            "closure": producer_emission.closure_sha256
                            if role == "PRODUCER"
                            else collector_emission.closure_sha256,
                        }
                    ),
                },
                checkpoint,
            )
    if known_failures:
        # Negative evidence needs no invented complete/empty interval. The existing
        # reducer consumes the same non-value ReconciledCoverage boundary.
        allowed = {s.binding() for s in slots}
        fallback = (
            project_local_coverage(
                producer_emission,
                collector_emission,
                admission=admission,
                admission_sha256=admission_sha256,
                slots=tuple(s for s in slots if s.binding() not in known_failures),
                schema_dir=schema_dir,
                decision_time=decision_time,
            )
            if len(known_failures) < len(slots)
            else None
        )

        def with_failures(slot: ReductionSlot) -> ReconciledCoverage:
            require(slot.binding() in allowed, "LOCAL_NATIVE_FAILURE_SLOT_REUSE")
            if slot.binding() in known_failures:
                return known_failures[slot.binding()]
            if fallback is not None:
                return fallback(slot)
            return ReconciledCoverage(
                slot.binding(),
                slot.identities(),
                Availability.UNKNOWN,
                canonical_sha256(
                    {
                        "producer": producer_emission.closure_sha256,
                        "collector": collector_emission.closure_sha256,
                    }
                ),
            )

        return with_failures
    if not rows:
        # Existing reducer's coverage=None path is UNKNOWN, not an empty fact.
        return None
    rows.sort(key=lambda r: (parse_utc(r["known_at"]), r["writer"], r["kind"]))
    previous = ZERO
    for i, r in enumerate(rows, 1):
        r["sequence"], r["previous"] = i, previous
        previous = canonical_sha256(r)
    raw = canonical_bytes({"version": VERSION, "admission": admission_sha256, "records": rows})
    seal = canonical_bytes(
        {
            "version": VERSION,
            "admission": admission_sha256,
            "journal_sha256": digest(raw),
            "count": len(rows),
            "head": previous,
            "sealed_at": max(
                (producer_emission.sealed_at, collector_emission.sealed_at), key=parse_utc
            ),
        }
    )
    coverage_type = GridLocalAsOfCoverage if admission.sampler_schedule == GRID_SCHEDULE else LocalAsOfCoverage
    return coverage_type(
        raw,
        seal,
        admission=admission,
        admission_sha256=admission_sha256,
        journal_sha256=digest(raw),
        seal_sha256=digest(seal),
        decision_time=decision_time,
    )
