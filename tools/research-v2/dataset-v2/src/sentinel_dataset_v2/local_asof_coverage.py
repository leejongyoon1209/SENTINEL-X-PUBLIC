"""Prospective trusted-local facts, with a separately timed audit seal.

Opt-in engineering draft only: no runtime writer, external custody, authentication
or Dataset qualification is provided. Admission and byte pins MUST be supplied
by a trusted caller outside candidate evidence. No legacy verifier fallback.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Any

from .canonical import canonical_bytes, canonical_sha256, format_utc, parse_utc
from .constants import PRIMARY_TELEMETRY_SOURCES, ViewType
from .constants import Availability as A
from .reduction import ReconciledCoverage, ReductionSlot
from .sealed import AssemblyError, digest, object_json, require
from .telemetry import CanonicalTelemetryEvent
from .time_contract import OpportunityTimes

VERSION = "LOCAL-LAB-ASOF-v1"
MAX_RECORDS = 4096
MAX_ROW_BYTES = 16384
MAX_BYTES = 8 * 1024 * 1024
ZERO = "0" * 64


@dataclass(frozen=True)
class LocalAdmission:
    """Externally admitted *fresh* run; never load authority from the archive."""

    run_id: str
    authorized_at: str
    run_created_at: str
    scope: str
    tenant: str
    account_epoch: tuple[str, str]
    service: str
    clock: str
    producer: str
    collector: str
    sampler_schedule: str
    capabilities: tuple[tuple[str, str], ...]

    def sha256(self) -> str:
        return canonical_sha256(asdict(self))


@dataclass(frozen=True)
class LocalDecision:
    coverage: ReconciledCoverage
    reason: str


def event_document(event: CanonicalTelemetryEvent) -> dict[str, Any]:
    """Exact original metadata and payload binding; not a replacement event."""
    return {
        **asdict(event),
        "event_time": format_utc(event.event_time),
        "ingest_time": format_utc(event.ingest_time),
    }


def slot_document(slot: ReductionSlot) -> dict[str, Any]:
    # Cutoff is checked against OpportunityTimes, not discovered from this key.
    return {
        "source": slot.source,
        "start": format_utc(slot.start),
        "end": format_utc(slot.end),
        "scope": slot.scope,
        "tenant": slot.tenant,
        "view": slot.view.value,
        "epoch": list(slot.account_epoch),
        "applicability": slot.applicability,
        "entity": slot.view_entity_key,
    }


def _keys(value: dict[str, Any], expected: str) -> None:
    require(set(value) == set(expected.split()), "LOCAL_ASOF_SCHEMA")


def _hash(value: Any) -> bool:
    return (
        isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)
    )


class LocalAsOfCoverage:
    """Immutable bounded byte snapshot -> existing reducer callback.

    The caller first admits original canonical events using the existing readers,
    then supplies independently pinned local capture facts. Hashes alone do not
    prove the trusted clock/process assumption. No on-disk output or model call.
    """

    def __init__(
        self,
        journal: bytes,
        seal: bytes,
        *,
        admission: LocalAdmission,
        admission_sha256: str,
        journal_sha256: str,
        seal_sha256: str,
        decision_time: datetime,
    ) -> None:
        self.admission = admission
        self.times = OpportunityTimes.from_decision_time(decision_time)
        self._records: list[dict[str, Any]] = []
        self.exact_event_duplicates = 0
        try:
            self._load(journal, seal, admission_sha256, journal_sha256, seal_sha256)
        except AssemblyError:
            raise
        except (ValueError, TypeError, KeyError, IndexError, OverflowError):
            raise AssemblyError("LOCAL_ASOF_MALFORMED") from None

    def _load(self, raw: bytes, seal_raw: bytes, policy_pin: str, pin: str, seal_pin: str) -> None:
        p = self.admission
        require(all(_hash(v) for v in (policy_pin, pin, seal_pin, p.scope)), "LOCAL_ASOF_PIN")
        require(p.sha256() == policy_pin, "LOCAL_ASOF_ADMISSION_CHANGED")
        require(
            parse_utc(p.authorized_at) <= parse_utc(p.run_created_at)
            and all(
                (
                    p.run_id,
                    p.tenant,
                    p.service,
                    p.clock,
                    p.sampler_schedule,
                    p.producer,
                    p.collector,
                )
            )
            and p.producer != p.collector
            and len(p.account_epoch) == 2
            and all(p.account_epoch),
            "LOCAL_ASOF_ADMISSION",
        )
        self._caps = dict(p.capabilities)
        require(
            len(p.capabilities) == len(self._caps) == 6
            and set(self._caps) == set(PRIMARY_TELEMETRY_SOURCES)
            and set(self._caps.values()) <= {"OBSERVED", "NOT_INSTRUMENTED", "NOT_APPLICABLE"},
            "LOCAL_ASOF_CAPABILITIES",
        )
        require(len(raw) <= MAX_BYTES and len(seal_raw) <= MAX_ROW_BYTES, "LOCAL_ASOF_BYTE_LIMIT")
        require(digest(raw) == pin and digest(seal_raw) == seal_pin, "LOCAL_ASOF_HASH")
        archive = object_json(raw)
        _keys(archive, "version admission records")
        require(
            archive["version"] == VERSION and archive["admission"] == policy_pin,
            "LOCAL_ASOF_VERSION",
        )
        records = archive["records"]
        require(
            isinstance(records, list) and 0 < len(records) <= MAX_RECORDS, "LOCAL_ASOF_ROW_LIMIT"
        )
        previous = ZERO
        writer_times: dict[str, datetime] = {}
        identities: dict[tuple[str, str], str] = {}
        last_known = parse_utc(p.run_created_at)
        for sequence, r in enumerate(records, 1):
            _keys(r, "sequence previous writer clock captured_at known_at slot kind data")
            require(len(canonical_bytes(r)) <= MAX_ROW_BYTES, "LOCAL_ASOF_ROW_LIMIT")
            require(
                type(r["sequence"]) is int
                and r["sequence"] == sequence
                and r["previous"] == previous,
                "LOCAL_ASOF_CHAIN",
            )
            expected_writer = p.collector if r["kind"] in {"EVENT", "COLLECTOR"} else p.producer
            require(
                r["kind"] in {"EVENT", "PRODUCER", "COLLECTOR", "SAMPLER"}
                and r["writer"] == expected_writer
                and r["clock"] == p.clock,
                "LOCAL_ASOF_WRITER",
            )
            captured, known = parse_utc(r["captured_at"]), parse_utc(r["known_at"])
            require(
                parse_utc(p.run_created_at) <= captured <= known
                and known >= writer_times.get(r["writer"], captured),
                "LOCAL_ASOF_CLOCK",
            )
            writer_times[r["writer"]] = known
            last_known = max(last_known, known)
            self._check_slot(r["slot"])
            if r["kind"] == "EVENT":
                event = r["data"]
                _keys(
                    event,
                    "collection_run_id telemetry_source event_id event_time ingest_time availability correlation source_payload source_payload_sha256",
                )
                require(
                    event["collection_run_id"] == p.run_id
                    and event["telemetry_source"] == r["slot"]["source"]
                    and event["availability"] == "OBSERVED"
                    # This is the hash of the original *native envelope*,
                    # not merely source_payload. Existing intake verifies
                    # those bytes; never reinterpret its hash here.
                    and _hash(event["source_payload_sha256"])
                    and isinstance(event["event_id"], str)
                    and bool(event["event_id"]),
                    "LOCAL_ASOF_EVENT_BINDING",
                )
                et, it = parse_utc(event["event_time"]), parse_utc(event["ingest_time"])
                require(
                    parse_utc(r["slot"]["start"]) <= et < parse_utc(r["slot"]["end"])
                    and et <= it <= captured,
                    "LOCAL_ASOF_EVENT_CLOCK",
                )
                tenant = event["correlation"]["tenant_id"]
                require(tenant == r["slot"]["tenant"], "LOCAL_ASOF_EVENT_SCOPE")
                if r["slot"]["view"] == "SERVICE":
                    require(
                        event["correlation"]["service_id"] == p.service, "LOCAL_ASOF_EVENT_SCOPE"
                    )
                identity = (event["telemetry_source"], event["event_id"])
                fingerprint = canonical_sha256(event)
                require(
                    identity not in identities or identities[identity] == fingerprint,
                    "LOCAL_ASOF_EVENT_CONFLICT",
                )
                self.exact_event_duplicates += int(identity in identities)
                identities[identity] = fingerprint
            elif r["kind"] in {"PRODUCER", "COLLECTOR"}:
                self._check_status(r)
            else:
                self._check_sampler(r)
            self._records.append(r)
            previous = canonical_sha256(r)
        s = object_json(seal_raw)
        _keys(s, "version admission journal_sha256 count head sealed_at")
        require(
            s["version"] == VERSION
            and s["admission"] == policy_pin
            and s["journal_sha256"] == pin
            and type(s["count"]) is int
            and s["count"] == len(records)
            and s["head"] == previous,
            "LOCAL_ASOF_SEAL_BINDING",
        )
        require(parse_utc(s["sealed_at"]) >= last_known, "LOCAL_ASOF_SEAL_CLOCK")
        self._evidence = canonical_sha256(
            {"admission": policy_pin, "journal": pin, "seal": seal_pin}
        )

    def _check_slot(self, s: dict[str, Any]) -> None:
        p = self.admission
        _keys(s, "source start end scope tenant view epoch applicability entity")
        require(
            s["source"] in self._caps
            and s["scope"] == p.scope
            and s["epoch"] == list(p.account_epoch)
            and s["applicability"] == self._caps[s["source"]],
            "LOCAL_ASOF_SCOPE",
        )
        start, end = parse_utc(s["start"]), parse_utc(s["end"])
        require(
            end - start == timedelta(seconds=60)
            and start.second == start.microsecond == 0
            and start >= parse_utc(p.run_created_at),
            "LOCAL_ASOF_INTERVAL",
        )
        resource = s["source"] == "SYSTEM_RESOURCE"
        require(
            (s["view"], s["tenant"], s["entity"])
            == (("SERVICE", None, p.service) if resource else ("TENANT", p.tenant, None)),
            "LOCAL_ASOF_VIEW",
        )

    def _check_status(self, r: dict[str, Any]) -> None:
        d = r["data"]
        _keys(d, "state through inventory pending gaps attempts native_ref")
        require(
            d["state"] in {"ACTIVE", "FAILED", "INTERRUPTED", "NOT_INSTRUMENTED", "NOT_APPLICABLE"}
            and _hash(d["native_ref"])
            and type(d["pending"]) is int
            and d["pending"] >= 0,
            "LOCAL_ASOF_STATUS",
        )
        start, end = parse_utc(r["slot"]["start"]), parse_utc(r["slot"]["end"])
        require(
            start <= parse_utc(d["through"]) <= end
            and parse_utc(d["through"]) <= parse_utc(r["captured_at"]),
            "LOCAL_ASOF_STATUS_CLOCK",
        )
        inventory = d["inventory"]
        require(
            isinstance(inventory, list)
            and all(_hash(h) for h in inventory)
            and len(inventory) == len(set(inventory)),
            "LOCAL_ASOF_INVENTORY",
        )
        require(
            isinstance(d["gaps"], list) and isinstance(d["attempts"], list), "LOCAL_ASOF_STATUS"
        )
        for gap in d["gaps"]:
            require(
                len(gap) == 2
                and start <= parse_utc(gap[0]) < parse_utc(gap[1]) <= parse_utc(d["through"]),
                "LOCAL_ASOF_GAP",
            )
        delivered: list[str] = []
        failed = False
        last_seq: int | None = None
        for attempt in d["attempts"]:
            _keys(attempt, "sequence at outcome event_hash")
            require(
                type(attempt["sequence"]) is int
                and attempt["sequence"] > 0
                and (last_seq is None or attempt["sequence"] == last_seq + 1)
                and start <= parse_utc(attempt["at"]) <= parse_utc(r["captured_at"])
                and attempt["outcome"] in {"SUCCEEDED", "FAILED", "PENDING"},
                "LOCAL_ASOF_ATTEMPT",
            )
            last_seq = attempt["sequence"]
            if attempt["outcome"] == "SUCCEEDED":
                require(_hash(attempt["event_hash"]), "LOCAL_ASOF_ATTEMPT")
                delivered.append(attempt["event_hash"])
            else:
                require(attempt["event_hash"] is None, "LOCAL_ASOF_ATTEMPT")
            failed |= attempt["outcome"] == "FAILED"
        require(set(delivered) == set(inventory), "LOCAL_ASOF_ATTEMPT_ACCOUNTING")
        require((d["state"] == "FAILED") == failed, "LOCAL_ASOF_FAILURE_ACCOUNTING")
        require(
            not any(a["outcome"] == "PENDING" for a in d["attempts"]) or d["pending"] > 0,
            "LOCAL_ASOF_PENDING_ACCOUNTING",
        )
        if d["state"] in {"NOT_INSTRUMENTED", "NOT_APPLICABLE"}:
            require(
                d["state"] == r["slot"]["applicability"] and not inventory and not d["attempts"],
                "LOCAL_ASOF_CAPABILITY_CONFLICT",
            )
        else:
            require(r["slot"]["applicability"] == "OBSERVED", "LOCAL_ASOF_CAPABILITY_CONFLICT")

    def _check_sampler(self, r: dict[str, Any]) -> None:
        d = r["data"]
        _keys(d, "schedule cadence_seconds previous_completed_at next_due opportunities native_ref")
        require(
            r["slot"]["source"] == "SYSTEM_RESOURCE"
            and d["schedule"] == self.admission.sampler_schedule
            and type(d["cadence_seconds"]) is int
            and d["cadence_seconds"] == 10
            and _hash(d["native_ref"]),
            "LOCAL_ASOF_SAMPLER",
        )
        # fixedDelay starts after invocation completion, not measurement end.
        previous_end = parse_utc(d["previous_completed_at"])
        start, end = parse_utc(r["slot"]["start"]), parse_utc(r["slot"]["end"])
        require(
            previous_end < start <= previous_end + timedelta(seconds=10),
            "LOCAL_ASOF_SAMPLER_ANCHOR",
        )
        last_seq: int | None = None
        for op in d["opportunities"]:
            _keys(
                op,
                "sequence due_at finished_at completed_at known_at outcome event_hash native_ref",
            )
            due, finished, completed, known = (
                parse_utc(op[k]) for k in ("due_at", "finished_at", "completed_at", "known_at")
            )
            require(
                type(op["sequence"]) is int
                and op["sequence"] > 0
                and (last_seq is None or op["sequence"] == last_seq + 1)
                and start <= due < end
                and due == previous_end + timedelta(seconds=10)
                and due <= finished <= completed <= known <= parse_utc(r["captured_at"])
                and op["outcome"] in {"OBSERVED", "FAILED", "PENDING"}
                and _hash(op["native_ref"]),
                "LOCAL_ASOF_SAMPLER_OPPORTUNITY",
            )
            require(
                _hash(op["event_hash"])
                if op["outcome"] == "OBSERVED"
                else op["event_hash"] is None,
                "LOCAL_ASOF_SAMPLER_EVENT",
            )
            previous_end, last_seq = completed, op["sequence"]
        require(
            parse_utc(d["next_due"]) == previous_end + timedelta(seconds=10),
            "LOCAL_ASOF_SAMPLER_NEXT",
        )

    def __call__(self, slot: ReductionSlot) -> ReconciledCoverage:
        return self.explain(slot).coverage

    def explain(self, slot: ReductionSlot) -> LocalDecision:
        try:
            return self._explain(slot)
        except AssemblyError:
            raise
        except (ValueError, TypeError, KeyError, IndexError, OverflowError):
            raise AssemblyError("LOCAL_ASOF_MALFORMED_SLOT") from None

    def _explain(self, slot: ReductionSlot) -> LocalDecision:
        def result(state: A, reason: str, sampler: bool = False) -> LocalDecision:
            return LocalDecision(
                ReconciledCoverage(
                    slot.binding(), slot.identities(), state, self._evidence, sampler
                ),
                reason,
            )

        # No SERVICE -> TENANT replication, even when the callback is called directly.
        if slot.source == "SYSTEM_RESOURCE" and slot.view != ViewType.SERVICE:
            require(not slot.events, "LOCAL_ASOF_RESOURCE_BROADCAST")
            return result(A.NOT_APPLICABLE, "SERVICE_ONLY")
        s = slot_document(slot)
        self._check_slot(s)
        target = slot.start == self.times.target_start and slot.end == self.times.target_end
        require(
            (target and slot.cutoff == self.times.score_available_time)
            or (
                slot.start in self.times.context_bucket_starts()
                and slot.end <= self.times.decision_time
                and slot.cutoff == self.times.decision_time
            ),
            "LOCAL_ASOF_CUTOFF",
        )
        event_allowed = (
            self.times.target_event_available if target else self.times.context_event_available
        )
        wanted: dict[str, dict[str, Any]] = {}
        ids: set[tuple[str, str]] = set()
        for event in slot.events:
            require(
                event_allowed(event.event_time, event.ingest_time)
                and slot.start <= event.event_time < slot.end
                and event.collection_run_id == self.admission.run_id
                and event.telemetry_source == slot.source
                and event.correlation["tenant_id"] == slot.tenant,
                "LOCAL_ASOF_ASOF_EVENT",
            )
            document = event_document(event)
            identity = (event.telemetry_source, event.event_id)
            require(identity not in ids, "LOCAL_ASOF_DUPLICATE_SLOT_EVENT")
            ids.add(identity)
            wanted[canonical_sha256(document)] = document
        records = [
            r for r in self._records if r["slot"] == s and parse_utc(r["known_at"]) <= slot.cutoff
        ]
        available = {
            canonical_sha256(r["data"]): r["data"] for r in records if r["kind"] == "EVENT"
        }
        if available != wanted:
            return result(A.UNKNOWN, "ASOF_EVENT_ACCOUNTING_UNAVAILABLE")
        statuses = []
        for kind in ("PRODUCER", "COLLECTOR"):
            matches = [r for r in records if r["kind"] == kind]
            if not matches:
                return result(A.UNKNOWN, "ORIGINAL_INTERVAL_FACT_MISSING")
            latest = max(parse_utc(r["known_at"]) for r in matches)
            selected = [r["data"] for r in matches if parse_utc(r["known_at"]) == latest]
            require(all(d == selected[0] for d in selected), "LOCAL_ASOF_STATUS_CONFLICT")
            statuses.append(selected[0])
        if any(d["state"] == "FAILED" for d in statuses):
            return result(A.FAILED_COLLECTION, "ORIGINAL_ATTEMPT_FAILED")
        if any(d["state"] == "INTERRUPTED" for d in statuses):
            return result(A.UNKNOWN, "SOURCE_INTERRUPTED")
        if any(d["gaps"] for d in statuses):
            return result(A.UNKNOWN, "OBSERVATION_GAP")
        if any(d["pending"] for d in statuses):
            return result(A.UNKNOWN, "PENDING_COLLECTION")
        if any(parse_utc(d["through"]) != slot.end for d in statuses):
            return result(A.UNKNOWN, "INTERVAL_NOT_COMPLETE")
        if any(set(d["inventory"]) != set(wanted) for d in statuses):
            return result(A.UNKNOWN, "PRODUCER_COLLECTOR_ACCOUNTING_MISMATCH")
        if slot.applicability in {"NOT_INSTRUMENTED", "NOT_APPLICABLE"}:
            require(
                not wanted and all(d["state"] == slot.applicability for d in statuses),
                "LOCAL_ASOF_CAPABILITY_CONFLICT",
            )
            return result(A(slot.applicability), "ADMITTED_SOURCE_CAPABILITY")
        sampler = False
        if slot.source == "SYSTEM_RESOURCE":
            matches = [r for r in records if r["kind"] == "SAMPLER"]
            if len(matches) != 1:
                return result(A.UNKNOWN, "SAMPLER_SUPPORT_UNAVAILABLE")
            data = matches[0]["data"]
            ops = data["opportunities"]
            if any(op["outcome"] == "FAILED" for op in ops):
                return result(A.FAILED_COLLECTION, "SAMPLER_ATTEMPT_FAILED")
            if (
                not ops
                or any(op["outcome"] == "PENDING" for op in ops)
                or parse_utc(data["next_due"]) < slot.end
            ):
                return result(A.UNKNOWN, "SAMPLER_GAP_OR_PENDING")
            require(
                len({op["event_hash"] for op in ops}) == len(ops), "LOCAL_ASOF_SAMPLER_DUPLICATE"
            )
            if {op["event_hash"] for op in ops} != set(wanted):
                return result(A.UNKNOWN, "SAMPLER_EVENT_ACCOUNTING_MISMATCH")
            for op in ops:
                sample_document = wanted[op["event_hash"]]
                require(
                    sample_document["event_time"] == op["finished_at"]
                    and sample_document["source_payload"]["sample_end"] == op["finished_at"],
                    "LOCAL_ASOF_SAMPLER_EVENT",
                )
            sampler = True
        return result(
            A.OBSERVED if wanted else A.OBSERVED_EMPTY, "ORIGINAL_ASOF_ACCOUNTED", sampler
        )
