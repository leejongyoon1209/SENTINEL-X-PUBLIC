"""Offline cutoff reconciliation candidate. It grants no dataset eligibility."""

from dataclasses import asdict, dataclass
from datetime import datetime
import re

from .canonical import canonical_sha256, format_utc, parse_utc
from .constants import PRIMARY_TELEMETRY_SOURCES
from .cut_custody import ROLES, CustodyPolicy, authenticate
from .journal_segments import sha
from .sealed import require
from .time_contract import OpportunityTimes


VERSION = 'dv2-cut-reconciliation-candidate-v1'
MAX_ROWS = 8192
SHA256 = re.compile(r'[0-9a-f]{64}')


@dataclass(frozen=True)
class SourceCut:
    status: str
    opportunities: int
    admitted: int
    late: int


def _hash(value):
    return type(value) is str and SHA256.fullmatch(value) is not None


def _ordinal(value):
    return type(value) is int and 0 <= value < 2**63


def _index(rows, fields, key):
    require(type(rows) is list and len(rows) <= MAX_ROWS, 'RECONCILIATION_ROWS')
    index = {}
    for row in rows:
        require(type(row) is dict and set(row) == fields, 'RECONCILIATION_ROW_SCHEMA')
        identity = key(row)
        require(identity not in index, 'RECONCILIATION_DUPLICATE')
        index[identity] = row
    return index


def _event_id(row):
    identity = row['id']
    require(type(identity) is str and 0 < len(identity) <= 128, 'RECONCILIATION_EVENT_ID')
    return identity


def _position(row):
    require(_ordinal(row['partition']) and _ordinal(row['offset']) and _hash(row['epoch']),
            'RECONCILIATION_BROKER_POSITION')
    return (row['partition'], row['epoch'], row['offset'])


def _reconcile_source(source, witness, producer, broker, collector, start, end, cutoff,
                      capture_binding, verified_source_frontiers, verified_durable_receipts):
    require(type(witness) is dict and set(witness) == {
        'state', 'observed_from', 'observed_through', 'first_sequence', 'next_sequence', 'opportunities',
    }, 'RECONCILIATION_WITNESS_SCHEMA')
    require(witness['state'] in ('ACTIVE', 'FAILED', 'INTERRUPTED', 'UNKNOWN'), 'RECONCILIATION_WITNESS_STATE')
    first, next_sequence = witness['first_sequence'], witness['next_sequence']
    require(_ordinal(first) and _ordinal(next_sequence) and 0 <= next_sequence-first <= MAX_ROWS,
            'RECONCILIATION_SOURCE_WATERMARK')
    opportunities = _index(witness['opportunities'], {'seq', 'id', 'event_time'}, _event_id)
    require(all(_ordinal(row['seq']) for row in opportunities.values()), 'RECONCILIATION_SOURCE_SEQUENCE')
    # The observed universe must come from an independently observed source
    # opportunity stream. Producer/Kafka/Collector agreement cannot provide it.
    complete = (
        canonical_sha256({'binding': capture_binding, 'source': source, 'frontier': witness}) in verified_source_frontiers
        and witness['state'] == 'ACTIVE'
        and parse_utc(witness['observed_from']) <= start
        and parse_utc(witness['observed_from']) <= parse_utc(witness['observed_through'])
        and cutoff <= parse_utc(witness['observed_through'])
        and sorted(row['seq'] for row in opportunities.values()) == list(range(first, next_sequence))
    )
    require(type(broker) is dict and set(broker) == {'ranges', 'records'}, 'RECONCILIATION_BROKER_SCHEMA')
    spans = _index(broker['ranges'], {'partition', 'epoch', 'first', 'next'}, _range_key)
    records = _index(broker['records'], {'partition', 'epoch', 'offset', 'id', 'wire_sha256'}, _position)
    offsets = {}
    for partition, epoch, offset in records:
        offsets.setdefault((partition, epoch), []).append(offset)
    require(len({key[0] for key in spans}) == len(spans), 'RECONCILIATION_PARTITION_RESET')
    complete &= bool(spans) and set(offsets) <= set(spans)
    for key, span in spans.items():
        lo, hi = span['first'], span['next']
        require(_ordinal(lo) and _ordinal(hi) and 0 <= hi-lo <= MAX_ROWS, 'RECONCILIATION_BROKER_WATERMARK')
        complete &= sorted(offsets.get(key, [])) == list(range(lo, hi))
    produced = _index(producer, {'id', 'partition', 'epoch', 'offset', 'event_time', 'wire_sha256'}, _event_id)
    require(type(collector) is dict and set(collector) == {'dispositions', 'sealed_identities'},
            'RECONCILIATION_COLLECTOR_SCHEMA')
    collected = _index(collector['dispositions'], {
        'id', 'partition', 'epoch', 'offset', 'event_time', 'wire_sha256', 'disposition',
        'ingest_time', 'durable_lower', 'durable_upper',
    }, _position)
    sealed = _index(collector['sealed_identities'], {'id', 'partition', 'epoch', 'offset', 'wire_sha256'}, _position)
    complete &= set(records) == set(collected)
    accepted = set()
    admitted = late = 0
    seen_ids = set()
    for position, wire in records.items():
        identity = _event_id(wire)
        row = collected.get(position)
        original = produced.get(identity)
        complete &= identity not in seen_ids
        seen_ids.add(identity)
        if row is None or original is None:
            complete = False
            continue
        require(_position(original) == position and _event_id(row) == identity
                and _hash(wire['wire_sha256']) and wire['wire_sha256'] == row['wire_sha256'] == original['wire_sha256']
                and row['event_time'] == original['event_time'], 'RECONCILIATION_WIRE_LINK')
        event = parse_utc(original['event_time'])
        ingest, low, high = map(parse_utc, (row['ingest_time'], row['durable_lower'], row['durable_upper']))
        require(event <= ingest <= low <= high, 'RECONCILIATION_CAUSAL_DURABILITY')
        require(row['disposition'] in ('ACCEPTED', 'REJECTED', 'QUARANTINED'), 'RECONCILIATION_DISPOSITION')
        if row['disposition'] == 'ACCEPTED':
            accepted.add(position)
            require(sealed.get(position) == wire, 'RECONCILIATION_SEALED_LINK')
        if not start <= event < end:
            require(identity not in opportunities, 'RECONCILIATION_EVENT_WINDOW')
            continue
        require(identity in opportunities and opportunities[identity]['event_time'] == original['event_time'],
                'RECONCILIATION_OPPORTUNITY_LINK')
        if row['disposition'] != 'ACCEPTED':
            complete = False
        elif ingest > cutoff:
            late += 1
        elif high <= cutoff:
            # This input comes from the verifier of the original time/receipt
            # path. Signing the replay projection later cannot populate it.
            pin = canonical_sha256({'binding': capture_binding, 'source': source, 'disposition': row})
            if pin in verified_durable_receipts:
                admitted += 1
            else:
                complete = False
        else:
            # A late durable receipt cannot reclassify pre-cutoff ingestion.
            complete = False
    complete &= set(opportunities) <= seen_ids and set(produced) == seen_ids and set(sealed) == accepted
    require(all(start <= parse_utc(row['event_time']) < end for row in opportunities.values()),
            'RECONCILIATION_EVENT_WINDOW')
    status = 'RECONCILED_CANDIDATE_ONLY' if complete else 'UNKNOWN'
    return SourceCut(status, len(opportunities), admitted, late)


def _range_key(row):
    require(_ordinal(row['partition']) and _hash(row['epoch']), 'RECONCILIATION_BROKER_POSITION')
    return row['partition'], row['epoch']


def audit_candidate(*, decision: datetime, view: str, run: str, inventory_sha256: str,
                    sealed_export_sha256: str, policy: CustodyPolicy,
                    expected_policy_sha256: str, records: tuple[bytes, ...],
                    verified_source_frontiers: frozenset[str] = frozenset(),
                    verified_durable_receipts: frozenset[str] = frozenset()) -> dict[str, SourceCut]:
    """Reconcile authenticated projections for one cut outside the official gate.

    The caller must pin deployed trust and the verified export independently.
    The custodian attests the independently observed source opportunity stream
    and its original durable receipts. The frontier and receipt pins must
    come from an independent verifier of the original capture and time path.
    This checker does not create that stream or timestamp any receipt.
    """
    require(canonical_sha256(asdict(policy)) == expected_policy_sha256 and policy.independence_attested
            and _hash(policy.attestation_sha256) and len(policy.roles) == len(ROLES)
            and all(len({getattr(role, field) for role in policy.roles}) == len(ROLES)
                    for field in ('principal', 'domain', 'public_key_hex')), 'RECONCILIATION_TRUST')
    require(view in ('CONTEXT', 'TARGET') and type(run) is str and bool(run)
            and _hash(inventory_sha256) and _hash(sealed_export_sha256), 'RECONCILIATION_BINDING')
    times = OpportunityTimes.from_decision_time(decision)
    start, end, cutoff = ((times.context_start, times.context_end, times.decision_time)
                          if view == 'CONTEXT' else
                          (times.target_start, times.target_end, times.score_available_time))
    capture_binding = {'decision': format_utc(times.decision_time), 'view': view, 'cutoff': format_utc(cutoff),
                       'run': run, 'inventory_sha256': inventory_sha256}
    binding = {**capture_binding, 'sealed_export_sha256': sealed_export_sha256}
    require(type(records) is tuple and len(records) == len(ROLES)
            and all(type(raw) is bytes and len(raw) <= 2*1024*1024 for raw in records),
            'RECONCILIATION_RECORD_LIMIT')
    require(type(verified_durable_receipts) is frozenset
            and len(verified_durable_receipts) <= MAX_ROWS * len(PRIMARY_TELEMETRY_SOURCES)
            and all(map(_hash, verified_durable_receipts)), 'RECONCILIATION_RECEIPT_PINS')
    require(type(verified_source_frontiers) is frozenset
            and len(verified_source_frontiers) <= len(PRIMARY_TELEMETRY_SOURCES)
            and all(map(_hash, verified_source_frontiers)), 'RECONCILIATION_FRONTIER_PINS')
    documents = []
    for role, trust, raw in zip(ROLES, policy.roles, records, strict=True):
        doc = authenticate(raw, trust)
        extra = {'attestation_sha256', 'projection_sha256'} if role == 'CUSTODIAN' else set()
        require(set(doc) == {'role', 'version', 'binding', 'sources', 'verified_at'} | extra
                and doc['role'] == role and doc['version'] == VERSION and doc['binding'] == binding
                and type(doc['sources']) is dict and set(doc['sources']) == set(PRIMARY_TELEMETRY_SOURCES),
                'RECONCILIATION_DOCUMENT')
        at = parse_utc(doc['verified_at'])
        require(cutoff <= at and parse_utc(policy.valid_from) <= at <= parse_utc(policy.valid_until),
                'RECONCILIATION_VERIFICATION_TIME')
        documents.append(doc)
    producer, collector, broker, witness = documents
    require(witness['attestation_sha256'] == policy.attestation_sha256
            and witness['projection_sha256'] == [sha(raw) for raw in records[:3]]
            and all(parse_utc(doc['verified_at']) <= parse_utc(witness['verified_at']) for doc in documents[:3]),
            'RECONCILIATION_CUSTODY')
    return {
        source: _reconcile_source(source, witness['sources'][source], producer['sources'][source],
                                  broker['sources'][source], collector['sources'][source], start, end, cutoff,
                                  capture_binding, verified_source_frontiers, verified_durable_receipts)
        for source in PRIMARY_TELEMETRY_SOURCES
    }
