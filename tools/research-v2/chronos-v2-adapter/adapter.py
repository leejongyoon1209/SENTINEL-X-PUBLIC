"""CPU-only NONCANONICAL data qualification. No model import or invocation.

The coverage callable is the existing upstream independent reconciliation trust
boundary. This module neither authenticates a new proof nor invents coverage.
Temporary bucket-major storage is NOT a frozen Chronos model axis contract.
"""
from __future__ import annotations

import json
import hashlib
import math
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

from sentinel_dataset_v2.access import ModelInputReader
from sentinel_dataset_v2.constants import Availability, ViewType
from sentinel_dataset_v2.feature_reducers import CANDIDATE_PIN, reduce_feature
from sentinel_dataset_v2.reduction import ReconciledCoverage, ReductionSlot
from sentinel_dataset_v2.telemetry import CanonicalTelemetryEvent
from sentinel_dataset_v2.time_contract import OpportunityTimes

SOURCES = ('AUTH', 'HTTP_REQUEST', 'HTTP_RESPONSE', 'APPLICATION', 'DATABASE', 'SYSTEM_RESOURCE')
FEATURES = (
    'AUTH.terminal_count', 'AUTH.bad_credentials_count', 'AUTH.success_ratio', 'AUTH.distinct_terminal_accounts',
    'HTTP_REQUEST.request_count', 'HTTP_REQUEST.consumed_bytes_sum', 'HTTP_REQUEST.parameter_count_mean', 'HTTP_REQUEST.distinct_routes',
    'HTTP_RESPONSE.response_count', 'HTTP_RESPONSE.client_error_ratio', 'HTTP_RESPONSE.completed_latency_mean', 'HTTP_RESPONSE.written_bytes_sum',
    'APPLICATION.operation_count', 'APPLICATION.denied_ratio', 'APPLICATION.completed_ratio', 'APPLICATION.completed_records_sum',
    'DATABASE.operation_count', 'DATABASE.failure_ratio', 'DATABASE.latency_mean', 'DATABASE.affected_rows_sum',
    'SYSTEM_RESOURCE.cpu_ratio_mean', 'SYSTEM_RESOURCE.heap_ratio_mean', 'SYSTEM_RESOURCE.db_pool_ratio_mean', 'SYSTEM_RESOURCE.active_requests_mean',
)
SCHEMA = 'noncanonical-chronos-v2-adapter-v1'
Coverage = Callable[[ReductionSlot], ReconciledCoverage | None]
USABLE = frozenset({'OBSERVED', 'OBSERVED_EMPTY'})
MISSING = frozenset(a.value for a in Availability) - USABLE


class AdapterError(ValueError):
    """Only fixed safe codes, never source values or arbitrary exception text."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise AdapterError(code)


@dataclass(frozen=True)
class TrainingBatch:
    """Restricted upstream metadata; not a tensor or model-call argument."""
    events: tuple[CanonicalTelemetryEvent, ...]
    tenant: str
    run: str
    account_epoch: tuple[str, str]
    scope_sha256: str
    membership: str
    canonical_version: str = '2.0.0'
    feature_spec_sha256: str = CANDIDATE_PIN
    feature_order: tuple[str, ...] = FEATURES

    def validate(self) -> None:
        require(self.membership == 'TRAIN_NORMAL', 'TRAIN_ONLY_ACCESS')
        require(self.canonical_version == '2.0.0', 'CANONICAL_SCHEMA_MISMATCH')
        require(self.feature_spec_sha256 == CANDIDATE_PIN, 'FEATURE_SPEC_MISMATCH')
        require(self.feature_order == FEATURES, 'FEATURE_ORDER_MISMATCH')
        require(bool(self.tenant) and bool(self.run), 'SCOPE_BINDING_MISSING')
        require(len(self.scope_sha256) == 64 and all(c in '0123456789abcdef' for c in self.scope_sha256), 'SCOPE_BINDING_MISSING')
        require(type(self.events) is tuple, 'EVENT_BATCH_SHAPE')
        seen = set()
        for e in self.events:
            require(type(e) is CanonicalTelemetryEvent, 'EVENT_TYPE')
            require(e.telemetry_source in SOURCES and e.collection_run_id == self.run, 'EVENT_SOURCE_OR_RUN_MISMATCH')
            require(e.event_time.tzinfo is not None and e.ingest_time.tzinfo is not None, 'TIMEZONE_REQUIRED')
            require(e.correlation.get('tenant_id') == self.tenant, 'TENANT_SCOPE_MISMATCH')
            identity = (e.telemetry_source, e.event_id)
            require(identity not in seen, 'DUPLICATE_EVENT_IDENTITY')
            seen.add(identity)


@dataclass(frozen=True)
class ContextFrame:
    values: tuple[tuple[float | int | None, ...], ...]
    availability: tuple[tuple[str, ...], ...]
    mask: tuple[tuple[bool, ...], ...]
    relative_seconds: tuple[int, ...]


@dataclass(frozen=True)
class TargetFrame:
    values: tuple[tuple[float | int | None, ...], ...]
    availability: tuple[tuple[str, ...], ...]
    mask: tuple[tuple[bool, ...], ...]


@dataclass(frozen=True)
class SelectionAudit:
    included: int
    late: int
    outside: int


def _cells(values: tuple, availability: tuple, masks: tuple, length: int) -> None:
    require(len(values) == len(availability) == len(masks) == length, 'FRAME_TIME_SHAPE')
    for vs, states, ms in zip(values, availability, masks, strict=True):
        require(len(vs) == len(states) == len(ms) == 24, 'FRAME_FEATURE_SHAPE')
        for value, state, m in zip(vs, states, ms, strict=True):
            require(type(state) is str and state in USABLE | MISSING, 'AVAILABILITY_INVALID')
            require(type(m) is bool and m == (state in USABLE), 'MASK_STATUS_MISMATCH')
            if m:
                require(type(value) in {int, float} and math.isfinite(value), 'NONNUMERIC_OR_NONFINITE_VALUE')
                require(state != 'OBSERVED_EMPTY' or value == 0, 'OBSERVED_EMPTY_VALUE')
            else:
                require(value is None, 'UNAVAILABLE_VALUE_MUST_BE_NULL')


def validate_context(frame: ContextFrame) -> None:
    require(type(frame) is ContextFrame, 'CONTEXT_ONLY_REQUIRED')
    _cells(frame.values, frame.availability, frame.mask, 60)
    require(all(type(v) is int for v in frame.relative_seconds)
            and frame.relative_seconds == tuple(range(-3600, 0, 60)), 'CONTEXT_OFFSETS')


def validate_target(frame: TargetFrame) -> None:
    require(type(frame) is TargetFrame, 'TARGET_ONLY_REQUIRED')
    _cells(frame.values, frame.availability, frame.mask, 1)


def _build(batch: TrainingBatch, decision: datetime, target: bool, coverage: Coverage | None,
           route_catalog: frozenset[str] | None) -> tuple[tuple, tuple, tuple, SelectionAudit]:
    batch.validate()
    times = OpportunityTimes.from_decision_time(decision)
    start = times.target_start if target else times.context_start
    end = times.target_end if target else times.context_end
    cutoff = times.score_available_time if target else times.decision_time
    length = 1 if target else 60
    buckets: list[list[CanonicalTelemetryEvent]] = [[] for _ in range(length)]
    included = late = outside = 0
    for e in batch.events:
        if not start <= e.event_time < end:
            outside += 1
        elif e.ingest_time > cutoff:
            late += 1
        else:
            buckets[int((e.event_time-start).total_seconds()//60)].append(e)
            included += 1
    values, availability, masks = [], [], []
    for index, events in enumerate(buckets):
        bstart = start + timedelta(minutes=index)
        results = []
        for pos in range(24):
            source = SOURCES[pos//4]
            selected = tuple(e for e in events if e.telemetry_source == source)
            slot = ReductionSlot(source, selected, bstart, bstart+timedelta(minutes=1), cutoff,
                                 batch.scope_sha256, batch.tenant, ViewType.TENANT,
                                 batch.account_epoch, 'OBSERVED')
            # The actual reducer's applicability, missingness and external
            # authenticated-coverage gates remain intact.
            results.append(reduce_feature(pos, slot, coverage=coverage, route_catalog=route_catalog))
        values.append(tuple(r.value for r in results))
        availability.append(tuple(r.state.value for r in results))
        masks.append(tuple(r.state.value in USABLE for r in results))
    v, a, m = tuple(values), tuple(availability), tuple(masks)
    _cells(v, a, m, length)
    return v, a, m, SelectionAudit(included, late, outside)


def build_context(batch: TrainingBatch, decision: datetime, *, coverage: Coverage | None = None,
                  route_catalog: frozenset[str] | None = None) -> tuple[ContextFrame, SelectionAudit]:
    v, a, m, audit = _build(batch, decision, False, coverage, route_catalog)
    result = ContextFrame(v, a, m, tuple(range(-3600, 0, 60)))
    validate_context(result)
    return result, audit


def build_target(batch: TrainingBatch, decision: datetime, *, coverage: Coverage | None = None,
                 route_catalog: frozenset[str] | None = None) -> tuple[TargetFrame, SelectionAudit]:
    """Restricted evaluator-side transformation, never a context/model input."""
    v, a, m, audit = _build(batch, decision, True, coverage, route_catalog)
    result = TargetFrame(v, a, m)
    validate_target(result)
    return result, audit


def require_numeric_context(frame: ContextFrame) -> None:
    validate_context(frame)
    require(any(any(row) for row in frame.mask), 'ALL_CONTEXT_VALUES_UNAVAILABLE')


def chronos_handoff(frame: ContextFrame) -> None:
    """Always fail closed; no model library, loading, prediction or callbacks."""
    require_numeric_context(frame)
    raise AdapterError('CHRONOS_API_MASK_BRIDGE_NOT_QUALIFIED')


def context_document(frame: ContextFrame) -> dict:
    validate_context(frame)
    return {'schema': SCHEMA, 'feature_spec_sha256': CANDIDATE_PIN,
            'feature_order': list(FEATURES), 'layout': 'PROVISIONAL_BUCKET_FEATURE',
            'values': frame.values, 'availability': frame.availability,
            'mask': frame.mask, 'relative_seconds': frame.relative_seconds}


def decode_context(doc: dict) -> ContextFrame:
    require(type(doc) is dict and set(doc) == {'schema','feature_spec_sha256','feature_order','layout','values','availability','mask','relative_seconds'}, 'MODEL_DOCUMENT_FIELD_ALLOWLIST')
    require(doc['schema'] == SCHEMA, 'ADAPTER_SCHEMA_MISMATCH')
    require(doc['feature_spec_sha256'] == CANDIDATE_PIN, 'FEATURE_SPEC_MISMATCH')
    require(tuple(doc['feature_order']) == FEATURES, 'FEATURE_ORDER_MISMATCH')
    require(doc['layout'] == 'PROVISIONAL_BUCKET_FEATURE', 'LAYOUT_NOT_QUALIFIED')
    f = ContextFrame(tuple(tuple(v) for v in doc['values']), tuple(tuple(v) for v in doc['availability']),
                     tuple(tuple(v) for v in doc['mask']), tuple(doc['relative_seconds']))
    validate_context(f)
    return f


def read_context_only(root: Path, relative: str, *, expected_sha256: str) -> ContextFrame:
    """Reuse the existing allowlisted reader. This is an API, not an OS sandbox."""
    path = ModelInputReader(root).resolve(relative)
    require(path.stat().st_size <= 1024*1024, 'MODEL_DOCUMENT_SIZE')
    raw = path.read_bytes()
    require(len(expected_sha256) == 64
            and hashlib.sha256(raw).hexdigest() == expected_sha256, 'MODEL_DOCUMENT_SHA256')
    return decode_context(json.loads(raw))
