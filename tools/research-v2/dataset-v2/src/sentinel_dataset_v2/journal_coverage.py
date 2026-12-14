"""Reuse local P1/P2 validators and reconcile independently verified as-of intervals.

The application supplies the independent verifier and establishes its authority
and custody. The default preserves UNKNOWN. Local offsets, hashes and source
counters retain their existing limited evidentiary meaning.
"""

from __future__ import annotations

import importlib
import re
from collections.abc import Callable
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .assembly import FeaturePlan
from .canonical import canonical_sha256, parse_utc
from .constants import Availability, ViewType
from .feature_reducers import candidate_plan
from .reduction import ReconciledCoverage, ReductionSlot
from .sealed import IntakeBindings, require
from .time_contract import OpportunityTimes


@dataclass(frozen=True)
class VerifiedIntervalEvidence:
    """An external verifier's result for one exact slot and original input set.

    The verifier must authenticate the independent producer cut and collector
    snapshot, their as-of availability, source health and exhaustive inventory.
    `known_at` is when that proof was independently available. An untrusted JSON
    flag or a locally recomputed digest cannot establish this boundary.
    """

    slot_binding: str
    input_inventory_sha256: str
    anchor_sha256: str
    known_at: datetime
    identities: tuple[tuple[str, str, str], ...]
    source_active: bool
    producer_complete: bool
    collector_complete: bool
    failure_times: tuple[datetime, ...] = ()


IntervalVerifier = Callable[
    [ReductionSlot, str], tuple[VerifiedIntervalEvidence, ...]
]


class ExistingJournalCoverage:
    """Recomputed local findings, never a substitute authenticated interval anchor."""

    def __init__(
        self,
        root: Path,
        pins: dict[str, str],
        bindings: IntakeBindings,
        *,
        roles: dict[str, str] | None = None,
        decision_time: datetime | None = None,
        interval_verifier: IntervalVerifier | None = None,
    ) -> None:
        require(
            interval_verifier is None or callable(interval_verifier),
            "JOURNAL_INTERVAL_VERIFIER",
        )
        require(
            interval_verifier is None or decision_time is not None,
            "JOURNAL_DECISION_TIME_REQUIRED",
        )
        self.times = (
            OpportunityTimes.from_decision_time(decision_time)
            if decision_time is not None
            else None
        )
        self.interval_verifier = interval_verifier
        # Dynamic optional imports avoid vendoring validators or imposing them on
        # users of the unrelated Dataset identity/schema foundation.
        modules = {
            name: importlib.import_module(name)
            for name in ("p1_producer", "p2_collector", "b1_producer", "b2_collector", "p6_export")
        }
        p1, p2, b1, b2, io = (modules[n] for n in modules)
        files = io.read_tree(root)
        require(files.keys() == pins.keys(), "JOURNAL_EXACT_PINNED_INPUT_SET")
        require(all(io.sha(raw) == pins[name] for name, raw in files.items()), "JOURNAL_INPUT_PIN")
        allowed = {
            "producer.json",
            "producer-anchor.json",
            "producer-cut.json",
            "collector.json",
            "broker-anchor.json",
            "collector-snapshots.json",
        }
        selected = {name: name for name in files} if roles is None else roles
        require(
            selected.keys() <= allowed
            and len(set(selected.values())) == len(selected)
            and set(selected.values()) <= files.keys(),
            "JOURNAL_UNSUPPORTED_ROLE",
        )
        data = {role: io.decode(files[name]) for role, name in selected.items()}
        self._original_cut_inputs = deepcopy(data)
        producer = data.get("producer.json")
        collector = data.get("collector.json")
        pa, ca = data.get("producer-anchor.json"), data.get("broker-anchor.json")
        b1_result = b2_result = linkage = None
        if isinstance(producer, dict) and producer.get("schema_version") in {b1.VERSION, b1.INTERVAL_VERSION}:
            b1_result, producer = b1.project(producer, pa, data.get("producer-cut.json"))
        if isinstance(collector, dict) and collector.get("schema_version") == b2.VERSION:
            original_collector = collector
            b2_result, collector = b2.project(collector, ca, data.get("collector-snapshots.json"))
            if producer is not None:
                linkage = b2.link_b1(original_collector, producer)
        producer_result = b1_result["p1"] if b1_result is not None else p1.reconcile(producer, pa)
        collector_result = b2_result["p2"] if b2_result is not None else p2.reconcile(collector, ca)
        self._interval_inputs_present = (
            all(isinstance(value, dict) for value in (producer, collector, pa, ca))
            and producer_result is not None and collector_result is not None
            and (b1_result is None or isinstance(data.get("producer-cut.json"), dict))
            and (b2_result is None or isinstance(data.get("collector-snapshots.json"), dict))
        )
        # No reinterpretation/reimplementation of their schema/journal checks.
        for result, field in (
            (producer_result, "producer_local_reconciliation"),
            (collector_result, "collector_local_reconciliation"),
        ):
            require(
                result is None or result[field] != "REJECTED", "JOURNAL_RECONCILIATION_REJECTED"
            )
        self.bindings = bindings
        self.scope_token = canonical_sha256(asdict(bindings))
        self.scopes: list[dict[str, Any]] = []
        for obj in (producer, collector, pa, ca):
            if not isinstance(obj, dict) or not isinstance(obj.get("scope"), dict):
                continue
            scope = obj["scope"]
            require(
                scope.get("run_id") == bindings.collection_run_id
                and scope.get("tenant_id") == bindings.tenant_scope
                and scope.get("schema_bundle_sha256") == bindings.schema_bundle_sha256
                and {k.lower(): v for k, v in scope.get("epochs", {}).items()}
                == bindings.pseudonym_epochs,
                "JOURNAL_DATASET_SCOPE_BINDING",
            )
            self.scopes.append(scope)
        require(
            not self.scopes or all(s == self.scopes[0] for s in self.scopes),
            "JOURNAL_CROSS_LAYER_SCOPE_BINDING",
        )
        self.canonical = (
            collector.get("canonical", [])
            if isinstance(collector, dict) and ca is not None and collector_result is not None
            else []
        )
        self._native_cut_inputs = deepcopy((producer, collector, pa, ca))
        validator_sources = {}
        for name, module in modules.items():
            source = module.__file__
            if source is None:
                raise ValueError("JOURNAL_VALIDATOR_SOURCE_UNAVAILABLE")
            validator_sources[name] = {
                "path": str(Path(source).resolve()),
                "sha256": io.sha(Path(source).read_bytes()),
            }
        records = [
            {"path": n, "sha256": io.sha(raw), "bytes": len(raw)}
            for n, raw in sorted(files.items())
        ]
        self.evidence_sha256 = canonical_sha256(records)
        self.report: dict[str, Any] = {
            "reused_functions": [
                "p6_export.read_tree/decode",
                "p1_producer.reconcile",
                "p2_collector.reconcile",
                "b1_producer.project (when supplied)",
                "b2_collector.project/link_b1 (when supplied)",
            ],
            "producer": producer_result,
            "collector": collector_result,
            "b1": b1_result,
            "b2": b2_result,
            "wire_link": linkage,
            "original_input_hashes": records,
            "input_roles": dict(selected),
            "validator_sources": validator_sources,
            "slot_coverage": "UNKNOWN",
            "authenticity": "EXTERNALLY_UNVERIFIED",
            "diagnostics": [
                "WALL_CLOCK_INTERVAL_WITNESS_NOT_AVAILABLE",
                "ASOF_SLOT_EXPECTATIONS_NOT_ESTABLISHED",
                "NO_AUTHORITATIVE_SAMPLER_HEALTH_INTERVAL",
            ],
        }
        if interval_verifier is not None:
            self.report["interval_verification"] = "APPLICATION_SUPPLIED_INDEPENDENT_VERIFIER"
            self.report["interval_findings"] = {}

    def native_cut_inputs(self) -> tuple[Any, Any, Any, Any]:
        """Unchanged locally validated projections; still not custody proof."""
        return deepcopy(self._native_cut_inputs)

    def native_segment_records(self, role: str) -> tuple[dict[str, Any], ...]:
        """Original B1/B2 rows, or unchanged P1/P2 snapshot rows, never rebased."""
        require(role in {"PRODUCER", "COLLECTOR"}, "JOURNAL_NATIVE_ROLE")
        producer = role == "PRODUCER"
        obj = self._original_cut_inputs.get("producer.json" if producer else "collector.json")
        require(isinstance(obj, dict), "JOURNAL_NATIVE_INPUT_MISSING")
        assert isinstance(obj, dict)
        key = ("journal" if "journal" in obj else "events") if producer else (
            "ledger" if "ledger" in obj else "canonical")
        return tuple(deepcopy(obj[key]))

    def diagnostics(self, slot: ReductionSlot) -> list[str]:
        require(
            slot.scope == self.scope_token and slot.tenant == self.bindings.tenant_scope,
            "JOURNAL_SLOT_SCOPE_BINDING",
        )
        codes = set(self.report["diagnostics"])
        if not self.scopes:
            codes.add("JOURNAL_SCOPE_UNAVAILABLE")
        elif not (
            parse_utc(self.scopes[0]["start"]) <= slot.start
            and slot.end <= parse_utc(self.scopes[0]["end_exclusive"])
        ):
            codes.add("SLOT_OUTSIDE_PROJECTION_TIME_SCOPE")
        if slot.source not in {"AUTH", "HTTP_REQUEST", "HTTP_RESPONSE"}:
            codes.add("P1_THREE_SOURCE_PROJECTION_LIMIT")
        by_id = {(r["telemetry_source"], r["event_id"]): r for r in self.canonical}
        for event in slot.events:
            row = by_id.get((event.telemetry_source, event.event_id))
            if row is None:
                codes.add("DATASET_EVENT_NOT_RECONCILED_BY_P2")
            elif (
                row["source_payload_sha256"] != event.source_payload_sha256
                or parse_utc(row["event_time"]) != event.event_time
                or parse_utc(row["ingest_time"]) != event.ingest_time
            ):
                codes.add("DATASET_EVENT_P2_BINDING_MISMATCH")
        return sorted(codes)

    def __call__(self, slot: ReductionSlot) -> ReconciledCoverage:
        codes = self.diagnostics(slot)
        if self.interval_verifier is None or not self._interval_inputs_present:
            return self._unknown(slot)
        # Phase one retains the existing three-source TENANT projection boundary.
        if slot.source not in {"AUTH", "HTTP_REQUEST", "HTTP_RESPONSE"}:
            return self._unknown(slot)
        require(slot.view == ViewType.TENANT, "JOURNAL_SLOT_VIEW")
        require(slot.applicability == "OBSERVED", "JOURNAL_SLOT_APPLICABILITY")
        epoch = self.bindings.pseudonym_epochs["account"]
        require(
            slot.account_epoch == (epoch["key_version"], epoch["key_epoch"]),
            "JOURNAL_SLOT_ACCOUNT_EPOCH",
        )
        require(
            not set(codes) - set(self.report["diagnostics"]),
            "JOURNAL_SLOT_OR_EVENT_BINDING",
        )
        self._validate_causal_slot(slot)
        # Copies protect the pinned snapshot from an application's mutable result.
        verified = self.interval_verifier(deepcopy(slot), self.evidence_sha256)
        require(type(verified) is tuple, "JOURNAL_INTERVAL_VERIFIER_RESULT")
        eligible: list[VerifiedIntervalEvidence] = []
        for witness in verified:
            require(
                type(witness) is VerifiedIntervalEvidence,
                "JOURNAL_INTERVAL_VERIFIER_RESULT",
            )
            require(
                isinstance(witness.known_at, datetime)
                and witness.known_at.tzinfo is not None
                and witness.known_at.utcoffset() == timedelta(0),
                "JOURNAL_INTERVAL_TIME",
            )
            # Future evidence cannot modify an earlier decision, even to failure.
            if witness.known_at <= slot.cutoff:
                eligible.append(witness)
        if not eligible:
            return self._unknown(slot)
        first = eligible[0]
        # Multiple as-of witnesses for an exact slot must agree on its verdict.
        for witness in eligible:
            self._validate_witness(slot, witness)
            require(
                (witness.identities, witness.source_active, witness.producer_complete,
                 witness.collector_complete, witness.failure_times)
                == (first.identities, first.source_active, first.producer_complete,
                    first.collector_complete, first.failure_times),
                "JOURNAL_INTERVAL_CONTRADICTION",
            )
        witness = min(eligible, key=lambda value: (value.known_at, value.anchor_sha256))
        state = Availability.UNKNOWN
        if witness.failure_times:
            state = Availability.FAILED_COLLECTION
        elif witness.source_active and witness.producer_complete and witness.collector_complete:
            state = Availability.OBSERVED if slot.events else Availability.OBSERVED_EMPTY
        evidence_sha = canonical_sha256({
            "input_inventory_sha256": self.evidence_sha256,
            "slot_binding": slot.binding(),
            "anchor_sha256": witness.anchor_sha256,
        })
        self.report["interval_findings"][slot.binding()] = {
            "state": state.value,
            "anchor_sha256": witness.anchor_sha256,
            "known_at": witness.known_at.isoformat(),
            "evidence_sha256": evidence_sha,
        }
        return ReconciledCoverage(
            slot.binding(), slot.identities(), state, evidence_sha, False
        )

    def _unknown(self, slot: ReductionSlot) -> ReconciledCoverage:
        return ReconciledCoverage(
            slot.binding(), slot.identities(), Availability.UNKNOWN, self.evidence_sha256, False
        )

    def _validate_causal_slot(self, slot: ReductionSlot) -> None:
        times = self.times
        require(times is not None, "JOURNAL_DECISION_TIME_REQUIRED")
        assert times is not None
        require(
            all(value.tzinfo is not None and value.utcoffset() == timedelta(0)
                for value in (slot.start, slot.end, slot.cutoff)),
            "JOURNAL_SLOT_TIME",
        )
        require(
            slot.start.second == 0 and slot.start.microsecond == 0
            and slot.end - slot.start == timedelta(seconds=60),
            "JOURNAL_BUCKET_BOUNDARY",
        )
        context = times.context_start <= slot.start and slot.end <= times.context_end
        target = slot.start == times.target_start and slot.end == times.target_end
        require(context or target, "JOURNAL_CAUSAL_WINDOW")
        expected_cutoff = times.decision_time if context else times.score_available_time
        require(slot.cutoff == expected_cutoff, "JOURNAL_CAUSAL_CUTOFF")
        for event in slot.events:
            require(
                event.collection_run_id == self.bindings.collection_run_id
                and event.telemetry_source == slot.source
                and event.correlation.get("tenant_id") == slot.tenant
                and slot.start <= event.event_time < slot.end
                and event.ingest_time <= slot.cutoff,
                "JOURNAL_CAUSAL_EVENT",
            )
        expected = tuple(sorted(
            (row["telemetry_source"], row["event_id"], row["source_payload_sha256"])
            for row in self.canonical
            if row["telemetry_source"] == slot.source
            and slot.start <= parse_utc(row["event_time"]) < slot.end
            and parse_utc(row["ingest_time"]) <= slot.cutoff
        ))
        require(slot.identities() == expected, "JOURNAL_ASOF_EVENT_INVENTORY")

    def _validate_witness(
        self, slot: ReductionSlot, witness: VerifiedIntervalEvidence
    ) -> None:
        require(
            witness.slot_binding == slot.binding()
            and witness.input_inventory_sha256 == self.evidence_sha256,
            "JOURNAL_INTERVAL_BINDING",
        )
        require(
            bool(re.fullmatch(r"[0-9a-f]{64}", witness.anchor_sha256))
            and slot.end <= witness.known_at <= slot.cutoff,
            "JOURNAL_INTERVAL_ANCHOR",
        )
        require(witness.identities == slot.identities(), "JOURNAL_INTERVAL_EVENT_INVENTORY")
        require(
            all(event.ingest_time <= witness.known_at for event in slot.events),
            "JOURNAL_INTERVAL_BEFORE_EVENT_INGEST",
        )
        require(
            all(type(value) is bool for value in (
                witness.source_active, witness.producer_complete, witness.collector_complete
            )) and type(witness.failure_times) is tuple,
            "JOURNAL_INTERVAL_STATE",
        )
        require(
            all(isinstance(value, datetime) and value.tzinfo is not None
                and value.utcoffset() == timedelta(0)
                and slot.start <= value < slot.end and value <= witness.known_at
                for value in witness.failure_times),
            "JOURNAL_INTERVAL_FAILURE_TIME",
        )

    def observations_asof(self, slot: ReductionSlot) -> tuple[dict[str, Any], ...]:
        """Local source history known by cutoff, never a positive interval proof.

        A producer's absent ingest timestamp is preserved, not replaced with its
        journal timestamp. Canonical event eligibility remains the assembler's job.
        """
        self.diagnostics(slot)
        b1 = self.report.get("b1") or {}
        return tuple(
            dict(row)
            for row in b1.get("source_observations", [])
            if row["telemetry_source"] == slot.source
            and row["view"] == slot.view.value
            and parse_utc(row["at"]) <= slot.cutoff
        )

    def feature_plan(self, *, route_catalog: frozenset[str] | None = None) -> FeaturePlan:
        return replace(
            candidate_plan(coverage=self, route_catalog=route_catalog), coverage_report=self.report
        )
