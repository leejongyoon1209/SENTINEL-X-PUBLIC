from base64 import b64encode
from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from sentinel_dataset_v2.canonical import canonical_bytes, canonical_sha256, format_utc
from sentinel_dataset_v2.constants import PRIMARY_TELEMETRY_SOURCES
from sentinel_dataset_v2.cut_custody import ROLES, CustodyPolicy, TrustRole
from sentinel_dataset_v2.cut_reconciliation import VERSION, audit_candidate
from sentinel_dataset_v2.journal_segments import sha


D = datetime(2026, 11, 18, 12, tzinfo=UTC)


def fixture(view, fault=None):
    target = view == 'TARGET'
    start = D if target else D - timedelta(hours=1)
    cutoff = D + timedelta(seconds=180) if target else D
    event_time = format_utc(start + timedelta(seconds=1))
    epoch = '7' * 64
    keys = [Ed25519PrivateKey.generate() for _ in ROLES]
    policy = CustodyPolicy(tuple(TrustRole(role, f'fixture-{i}', keys[i].public_key().public_bytes_raw().hex())
                                 for i, role in enumerate(ROLES)),
                           format_utc(start), format_utc(cutoff + timedelta(hours=1)), True, '1'*64)
    capture_binding = {'run': 'fixture-run', 'inventory_sha256': '2'*64, 'view': view,
                       'decision': format_utc(D), 'cutoff': format_utc(cutoff)}
    binding = {**capture_binding, 'sealed_export_sha256': '3'*64}
    before = {'id': 'in-window', 'partition': 0, 'epoch': epoch, 'offset': 6, 'wire_sha256': '4'*64}
    after = {**before, 'id': 'late', 'offset': 7, 'wire_sha256': '5'*64}
    outside = {**before, 'id': 'post-window', 'offset': 8, 'wire_sha256': '6'*64}
    event = {**before, 'event_time': event_time, 'disposition': 'ACCEPTED',
             'ingest_time': format_utc(cutoff - timedelta(seconds=1)),
             'durable_lower': format_utc(cutoff - timedelta(seconds=1)),
             'durable_upper': format_utc(cutoff)}
    late = {**event, **after, 'ingest_time': format_utc(cutoff + timedelta(seconds=1)),
            'durable_lower': format_utc(cutoff + timedelta(seconds=1)),
            'durable_upper': format_utc(cutoff + timedelta(seconds=2))}
    appended = {**late, **outside, 'event_time': format_utc(cutoff + timedelta(seconds=1))}
    producer_rows = [{**wire, 'event_time': disposition['event_time']} for wire, disposition
                     in ((before, event), (after, late), (outside, appended))]
    receipts = frozenset(canonical_sha256({'binding': capture_binding, 'source': s, 'disposition': event})
                         for s in PRIMARY_TELEMETRY_SOURCES)
    payloads = [producer_rows, {'dispositions': [event, late, appended],
                               'sealed_identities': [before, after, outside]},
                {'ranges': [{'partition': 0, 'epoch': epoch, 'first': 6, 'next': 9}],
                 'records': [before, after, outside]},
                {'state': 'ACTIVE', 'observed_from': format_utc(start),
                 'observed_through': format_utc(cutoff), 'first_sequence': 1, 'next_sequence': 3,
                 'opportunities': [{'seq': 1, 'id': 'in-window', 'event_time': event_time},
                                   {'seq': 2, 'id': 'late', 'event_time': event_time}]}]
    documents = [dict(version=VERSION, role=role, binding=binding, verified_at=format_utc(cutoff + timedelta(seconds=5)),
                      sources={s: deepcopy(payloads[i]) for s in PRIMARY_TELEMETRY_SOURCES})
                 for i, role in enumerate(ROLES)]
    if fault == 'source-gap':
        documents[3]['sources']['AUTH']['next_sequence'] = 4
    if fault == 'broker-gap':
        documents[2]['sources']['AUTH']['ranges'][0]['next'] = 10
    if fault == 'missing-receipt':
        receipts = frozenset()
    if fault == 'ambiguous':
        documents[1]['sources']['AUTH']['dispositions'][0]['durable_upper'] = late['durable_upper']
    if fault == 'late-durability':
        original = documents[1]['sources']['AUTH']['dispositions'][0]
        original['durable_lower'] = late['durable_lower']
        original['durable_upper'] = late['durable_upper']
    if fault == 'wire':
        documents[0]['sources']['AUTH'][0]['wire_sha256'] = 'e'*64
    if fault == 'export':
        documents[1]['sources']['AUTH']['sealed_identities'].pop(0)
    if fault == 'reset':
        documents[2]['sources']['AUTH']['ranges'].append({'partition': 0, 'epoch': '8'*64, 'first': 0, 'next': 0})
    if fault in ('known-empty', 'unknown-empty'):
        documents[0]['sources']['AUTH'] = []
        documents[1]['sources']['AUTH'] = {'dispositions': [], 'sealed_identities': []}
        documents[2]['sources']['AUTH'] = {'ranges': [dict(payloads[2]['ranges'][0], next=6)], 'records': []}
        source = documents[3]['sources']['AUTH']
        source.update(state='ACTIVE' if fault == 'known-empty' else 'UNKNOWN', next_sequence=1, opportunities=[])
    frontiers = frozenset(canonical_sha256({'binding': capture_binding, 'source': s, 'frontier': row})
                          for s, row in documents[3]['sources'].items())
    if fault == 'unwitnessed-denominator':
        frontiers = frozenset()

    def sign(i):
        raw = canonical_bytes(documents[i])
        return canonical_bytes({'payload': documents[i], 'signature': b64encode(keys[i].sign(raw)).decode()})

    first = tuple(sign(i) for i in range(3))
    documents[3].update(attestation_sha256=policy.attestation_sha256,
                        projection_sha256=[sha(row) for row in first])
    return dict(decision=D, view=view, run=binding['run'], inventory_sha256=binding['inventory_sha256'],
                sealed_export_sha256=binding['sealed_export_sha256'], policy=policy,
                expected_policy_sha256=canonical_sha256(asdict(policy)), records=first+(sign(3),),
                verified_source_frontiers=frontiers, verified_durable_receipts=receipts)


@pytest.mark.parametrize('view', ['CONTEXT', 'TARGET'])
def test_at_cutoff_late_and_append_are_distinct(view):
    result = audit_candidate(**fixture(view))
    assert set(result) == set(PRIMARY_TELEMETRY_SOURCES)
    assert all((r.status, r.opportunities, r.admitted, r.late) == ('RECONCILED_CANDIDATE_ONLY', 2, 1, 1)
               for r in result.values())


@pytest.mark.parametrize('fault', ['source-gap', 'broker-gap', 'missing-receipt', 'ambiguous',
                                  'late-durability', 'unwitnessed-denominator'])
def test_agreement_cannot_hide_missing_or_ambiguous_cut_fact(fault):
    result = audit_candidate(**fixture('CONTEXT', fault))['AUTH']
    assert result.status == 'UNKNOWN' and result.late == 1


def test_empty_cut_needs_an_active_independent_frontier():
    known = audit_candidate(**fixture('CONTEXT', 'known-empty'))['AUTH']
    unknown = audit_candidate(**fixture('CONTEXT', 'unknown-empty'))['AUTH']
    assert known.status == 'RECONCILED_CANDIDATE_ONLY' and known.opportunities == known.admitted == 0
    assert unknown.status == 'UNKNOWN'


@pytest.mark.parametrize('fault, code', [('wire', 'WIRE_LINK'), ('export', 'SEALED_LINK'), ('reset', 'PARTITION_RESET')])
def test_corruption_or_broker_reset_rejected(fault, code):
    with pytest.raises(ValueError, match='RECONCILIATION_'+code):
        audit_candidate(**fixture('TARGET', fault))


def test_export_pin_cannot_be_substituted():
    inputs = fixture('TARGET')
    inputs['sealed_export_sha256'] = 'a'*64
    with pytest.raises(ValueError, match='RECONCILIATION_DOCUMENT'):
        audit_candidate(**inputs)
