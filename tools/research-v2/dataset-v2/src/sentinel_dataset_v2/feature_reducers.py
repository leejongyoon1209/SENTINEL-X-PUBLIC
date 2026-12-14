"""Explicit working-candidate reducers. Never eval proposal expressions or freeze it."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import replace
from fractions import Fraction
from functools import partial
from pathlib import Path
from typing import Any

from .assembly import FeaturePlan, FeatureReducer
from .canonical import parse_utc
from .constants import Availability as A
from .constants import ViewType
from .reduction import FeatureValue, ReconciledCoverage, ReductionSlot
from .sealed import digest, require

CANDIDATE_PIN = "bfdef7e0ef2ea2480d3ec1432152b6e920b2d65a7f4fa024cb59433148c05d8a"
type CoverageProvider = Callable[[ReductionSlot], ReconciledCoverage | None]


def missing(state: A = A.UNKNOWN, reason: str = "FIELD_UNAVAILABLE") -> FeatureValue:
    return FeatureValue(None, state, reason)


def number(value: Any) -> Fraction:
    if type(value) is int and 0 <= value <= 9007199254740991:
        return Fraction(value)
    if isinstance(value, str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
        return Fraction(value)
    raise ValueError("INVALID_NUMERIC_FIELD")


def finish(value: Fraction | int, *, ratio: bool = False, empty: bool = False) -> FeatureValue:
    require(0 <= value <= (1 if ratio else 9007199254740991), "FEATURE_NUMERIC_BOUNDS")
    result = FeatureValue(
        float(value),
        A.OBSERVED_EMPTY if empty else A.OBSERVED,
        "COVERAGE_BACKED_EMPTY" if empty else "REDUCED",
    )
    result.validate()
    return result


def _legacy_unused(_: tuple[Mapping[str, Any], ...]) -> None:
    return None


def _reduce_feature(
    position: int,
    slot: ReductionSlot,
    *,
    coverage: CoverageProvider | None = None,
    route_catalog: frozenset[str] | None = None,
) -> FeatureValue:
    require(0 <= position < 24, "REDUCER_POSITION")
    expected_source = (
        "AUTH",
        "HTTP_REQUEST",
        "HTTP_RESPONSE",
        "APPLICATION",
        "DATABASE",
        "SYSTEM_RESOURCE",
    )[position // 4]
    require(0 <= position < 24 and slot.source == expected_source, "REDUCER_SOURCE_BINDING")
    if position >= 20 and slot.view != ViewType.SERVICE:
        return missing(A.NOT_APPLICABLE, "RESOURCE_SERVICE_VIEW_ONLY")
    if slot.applicability != "OBSERVED":
        require(
            not any(e.availability == "OBSERVED" for e in slot.events),
            "APPLICABILITY_CONTRADICTION",
        )
        require(
            slot.applicability not in {"OBSERVED_EMPTY", "ABLATION_WITHHELD"},
            "INVALID_APPLICABILITY",
        )
        return missing(A(slot.applicability), "SOURCE_APPLICABILITY")
    if position == 15:
        return missing(A.NOT_INSTRUMENTED, "APPLICATION_RECORD_COUNT_NOT_EMITTED")
    if position == 23:
        return missing(A.NOT_INSTRUMENTED, "ACTIVE_REQUESTS_NOT_INSTRUMENTED")
    require((slot.end - slot.start).total_seconds() == 60, "REDUCER_SLOT_BOUNDARY")
    require(slot.start.second == 0 and slot.start.microsecond == 0, "REDUCER_SLOT_BOUNDARY")
    for event in slot.events:
        require(event.telemetry_source == slot.source, "REDUCER_SOURCE_BINDING")
        require(
            slot.start <= event.event_time < slot.end and event.ingest_time <= slot.cutoff,
            "REDUCER_TIME_BINDING",
        )
        require(event.correlation["tenant_id"] == slot.tenant, "REDUCER_TENANT_BINDING")
    identities = [(e.telemetry_source, e.event_id) for e in slot.events]
    require(len(identities) == len(set(identities)), "REDUCER_REQUIRES_DEDUPLICATED_INPUT")
    decision = coverage(slot) if coverage is not None else None
    if decision is None:
        return missing(reason="AUTHORITATIVE_SLOT_COVERAGE_UNAVAILABLE")
    require(
        decision.binding == slot.binding() and decision.identities == slot.identities(),
        "COVERAGE_SCOPE_OR_INVENTORY_MISMATCH",
    )
    require(bool(re.fullmatch(r"[0-9a-f]{64}", decision.evidence_sha256)), "COVERAGE_REFERENCE")
    if decision.state not in {A.OBSERVED, A.OBSERVED_EMPTY}:
        return missing(decision.state, "COVERAGE_UNAVAILABLE")
    require((decision.state == A.OBSERVED_EMPTY) == (not slot.events), "FALSE_OBSERVED_EMPTY")
    states = {e.availability for e in slot.events}
    if states - {"OBSERVED"}:
        state = next(iter(states)) if len(states) == 1 else "UNKNOWN"
        return missing(
            A(state) if state not in {"OBSERVED", "OBSERVED_EMPTY"} else A.UNKNOWN,
            "SOURCE_OBSERVATION_UNAVAILABLE",
        )
    payloads = [e.source_payload for e in slot.events]
    # No raw key leaves this function. Intake already checked pseudonym contexts
    # against the run epoch; keys are scoped by tenant+epoch, not an ML vocabulary.
    if position <= 3:
        selected = [
            e
            for e in slot.events
            if e.source_payload["auth_event_type"]
            in {"AUTHENTICATION_SUCCESS", "AUTHENTICATION_FAILURE"}
        ]
        if position == 0:
            return finish(len(selected), empty=not selected)
        if position == 1:
            n = sum(
                e.source_payload["auth_event_type"] == "AUTHENTICATION_FAILURE"
                and e.source_payload["failure_category"] == "BAD_CREDENTIALS"
                for e in selected
            )
            return finish(n, empty=n == 0)
        if position == 2:
            return (
                finish(
                    Fraction(
                        sum(
                            e.source_payload["auth_event_type"] == "AUTHENTICATION_SUCCESS"
                            for e in selected
                        ),
                        len(selected),
                    ),
                    ratio=True,
                )
                if selected
                else missing(reason="EMPTY_DENOMINATOR")
            )
        keys = [e.correlation["account_key"] for e in selected]
        if any(not isinstance(k, str) or re.fullmatch(r"[0-9a-f]{64}", k) is None for k in keys):
            return missing(reason="ACCOUNT_CONTEXT_UNAVAILABLE")
        return finish(len({(slot.tenant, *slot.account_epoch, k) for k in keys}), empty=not keys)
    if position in {4, 8, 12, 16}:
        return finish(len(payloads), empty=not payloads)
    try:
        if position in {5, 11}:
            field, basis = (
                ("request_bytes", "APP_CONSUMED_BYTES")
                if position == 5
                else ("response_bytes", "APP_WRITTEN_BYTES")
            )
            if any(
                p["measurement_complete"] is not True or p["measurement_basis"] != basis
                for p in payloads
            ):
                return missing(reason="INCOMPLETE_BYTE_MEASUREMENT")
            return finish(sum((number(p[field]) for p in payloads), Fraction()), empty=not payloads)
        if position == 6:
            if any(
                p["parameter_parse_state"] != "OBSERVED"
                or p["parameter_metadata"] is None
                or p["parameter_metadata"]["count_overflow"] is not False
                for p in payloads
            ):
                return missing(reason="PARAMETER_MEASUREMENT_UNAVAILABLE")
            vals = [number(p["parameter_metadata"]["count"]) for p in payloads]
            if any(v > 64 for v in vals):
                return missing(reason="PARAMETER_BOUNDS")
            return (
                finish(sum(vals, Fraction()) / len(vals))
                if vals
                else missing(reason="EMPTY_DENOMINATOR")
            )
        if position == 7:
            if route_catalog is None:
                return missing(reason="APPROVED_ROUTE_CATALOG_UNAVAILABLE")
            routes = [p["route_template"] for p in payloads]
            if any(r == "/_unavailable" or r not in route_catalog for r in routes):
                return missing(reason="UNRESOLVED_ROUTE")
            return finish(len(set(routes)), empty=not routes)
        if position in {9, 13, 14, 17}:
            if not payloads:
                return missing(reason="EMPTY_DENOMINATOR")
            if position == 9:
                classes = {
                    1: "INFORMATIONAL",
                    2: "SUCCESS",
                    3: "REDIRECTION",
                    4: "CLIENT_ERROR",
                    5: "SERVER_ERROR",
                }
                if any(
                    type(p["status_code"]) is not int
                    or p["status_class"] != classes.get(p["status_code"] // 100)
                    or not 100 <= p["status_code"] <= 599
                    for p in payloads
                ):
                    return missing(reason="STATUS_CLASS_UNAVAILABLE_OR_INCONSISTENT")
                n = sum(p["status_class"] == "CLIENT_ERROR" for p in payloads)
            elif position == 13:
                if any(p["authorization_outcome"] not in {"ALLOWED", "DENIED"} for p in payloads):
                    return missing(reason="AUTHORIZATION_OUTCOME_UNAVAILABLE")
                n = sum(p["authorization_outcome"] == "DENIED" for p in payloads)
            elif position == 14:
                if any(
                    p["business_outcome"] not in {"COMPLETED", "FAILED", "DENIED", "CANCELLED"}
                    for p in payloads
                ):
                    return missing(reason="BUSINESS_OUTCOME_UNAVAILABLE")
                n = sum(p["business_outcome"] == "COMPLETED" for p in payloads)
            else:
                if any(
                    p["db_outcome"] not in {"SUCCESS", "FAILURE", "TIMEOUT", "CANCELLED"}
                    for p in payloads
                ):
                    return missing(reason="DB_OUTCOME_UNAVAILABLE")
                n = sum(p["db_outcome"] != "SUCCESS" for p in payloads)
            return finish(Fraction(n, len(payloads)), ratio=True)
        if position in {10, 18}:
            selected_payloads = (
                [p for p in payloads if p["completion_state"] == "COMPLETED"]
                if position == 10
                else payloads
            )
            vals = [number(p["latency_micros"]) for p in selected_payloads]
            return (
                finish(sum(vals, Fraction()) / len(vals))
                if vals
                else missing(reason="EMPTY_DENOMINATOR")
            )
        if position == 19:
            vals = [
                number(p["rows_affected"])
                for p in payloads
                if p["operation"] in {"INSERT", "UPDATE", "DELETE"}
            ]
            return finish(sum(vals, Fraction()), empty=not vals)
        if position in {20, 21, 22}:
            if not decision.sampler_support_complete:
                return missing(reason="SAMPLER_SUPPORT_UNPROVEN")
            if not payloads:
                return missing(reason="NO_RESOURCE_SAMPLES")
            scopes = {
                (
                    e.correlation["service_id"],
                    e.correlation["instance_id"],
                    e.source_payload["capacity_revision"],
                )
                for e in slot.events
            }
            if (
                len(scopes) != 1
                or any(not all(s) for s in scopes)
                or not slot.view_entity_key
                or any(s[0] != slot.view_entity_key for s in scopes)
            ):
                return missing(reason="RESOURCE_CAPACITY_OR_INSTANCE_AMBIGUITY")
            intervals = sorted(
                (parse_utc(p["sample_start"]), parse_utc(p["sample_end"])) for p in payloads
            )
            if any(start >= end for start, end in intervals) or any(
                intervals[i - 1][1] > intervals[i][0] for i in range(1, len(intervals))
            ):
                return missing(reason="RESOURCE_INTERVAL_CONFLICT")
            if any(
                parse_utc(p["sample_end"]) != e.event_time
                for p, e in zip(payloads, slot.events, strict=True)
            ):
                return missing(reason="RESOURCE_EVENT_TIME_MISMATCH")
            group = ("cpu_ratio", "memory", "db_pool")[position - 20]
            unavailable = {
                p["metric_availability"][group]
                for p in payloads
                if p["metric_availability"][group] != "OBSERVED"
            }
            if unavailable:
                state = A(next(iter(unavailable))) if len(unavailable) == 1 else A.UNKNOWN
                return missing(state, "RESOURCE_METRIC_UNAVAILABLE")
            vals = []
            for p in payloads:
                m = p["metrics"]
                if position == 20:
                    v = number(m["cpu_ratio"])
                else:
                    numerator, denominator = (
                        ("heap_used_bytes", "heap_capacity_bytes")
                        if position == 21
                        else ("db_pool_active", "db_pool_capacity")
                    )
                    cap = number(m[denominator])
                    if cap <= 0:
                        return missing(reason="RESOURCE_CAPACITY_INVALID")
                    v = number(m[numerator]) / cap
                if not 0 <= v <= 1:
                    return missing(reason="RESOURCE_RATIO_INVALID")
                vals.append(v)
            return finish(sum(vals, Fraction()) / len(vals), ratio=True)
    except (ValueError, KeyError, TypeError, ZeroDivisionError):
        return missing(reason="REQUIRED_FIELD_INVALID")
    return missing(reason="UNIMPLEMENTED_FEATURE")


def reduce_feature(
    position: int,
    slot: ReductionSlot,
    *,
    coverage: CoverageProvider | None = None,
    route_catalog: frozenset[str] | None = None,
) -> FeatureValue:
    decision = (
        coverage(slot)
        if coverage is not None
        and position not in {15, 23}
        and not (position >= 20 and slot.view != ViewType.SERVICE)
        else None
    )
    result = _reduce_feature(
        position, slot, coverage=lambda _: decision, route_catalog=route_catalog
    )
    result.validate()
    return replace(result, evidence_sha256=decision.evidence_sha256 if decision else None)


def candidate_plan(
    *,
    coverage: CoverageProvider | None = None,
    route_catalog: frozenset[str] | None = None,
) -> FeaturePlan:
    directory = Path(__file__).resolve().parents[2] / "config"
    raw = (directory / "feature-spec-v2.0.1.yaml").read_bytes()
    require(digest(raw) == CANDIDATE_PIN, "WORKING_CANDIDATE_CHANGED")
    spec = json.loads(raw)
    metadata = json.loads((directory / "feature-spec-v2.0.1.metadata.json").read_bytes())
    require(metadata["lifecycle_state"] == "DRAFT", "WORKING_CANDIDATE_NOT_DRAFT")
    plan = FeaturePlan(
        metadata,
        raw,
        tuple(
            FeatureReducer(
                f["source"],
                f["id"],
                _legacy_unused,
                partial(
                    reduce_feature, f["position"], coverage=coverage, route_catalog=route_catalog
                ),
            )
            for f in spec["features"]
        ),
    )
    plan.validate()
    return plan
