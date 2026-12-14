from datetime import UTC, datetime, timedelta
from hashlib import sha256
from base64 import b64encode
import io
import json
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from sentinel_dataset_v2.constants import PRIMARY_TELEMETRY_SOURCES
from sentinel_dataset_v2.canonical import canonical_bytes, canonical_sha256
from sentinel_dataset_v2.local_native_emission import NativeEmission
from sentinel_dataset_v2.opportunity_links import audit_links
from sentinel_dataset_v2.opportunity_observer import (
    Frame, WitnessJournal, audit_precommitted_times, read_verified_prefix, verify_snapshot,
)
from sentinel_dataset_v2.sealed import IntakeBindings, SealedIntake, TOPICS
from sentinel_dataset_v2.telemetry import CanonicalTelemetryEvent


NOW = datetime(2026, 11, 18, tzinfo=UTC)
AT = '2026-11-18T00:00:00Z'


def frame(run, source, opportunity, phase='OPEN', event='-', wire='-'):
    return Frame.parse(('\t'.join((run, source, opportunity, phase, AT, event, wire)) + '\n').encode())


def test_native_fsync_signed_chain_and_immutable_prefix(tmp_path):
    run = str(uuid4())
    key = Ed25519PrivateKey.generate()
    p = tmp_path / 'opportunities.jsonl'
    with p.open('xb') as output:
        w = WitnessJournal(output, key, run, NOW, NOW + timedelta(minutes=1))
        for i, source in enumerate(PRIMARY_TELEMETRY_SOURCES):
            op = str(uuid4())
            w.append(frame(run, source, op))
            if i == 0:
                cut_bytes = p.read_bytes()
                cut_head = w.snapshot()['head_sha256']
            if i == 1:
                w.append(frame(run, source, op, 'MISSED'))
            else:
                w.append(frame(run, source, op, 'BOUND', str(uuid4()), 'a' * 64))
        assert w.snapshot()['unresolved'] == 0
        assert w.snapshot()['cutoff_completeness'] == 'UNKNOWN'
    raw = p.read_bytes()
    assert raw.startswith(cut_bytes)
    assert len(read_verified_prefix(io.BytesIO(cut_bytes), key.public_key(), run, cut_head)) == 1
    assert len(read_verified_prefix(io.BytesIO(raw), key.public_key(), run, w.head)) == 12
    assert len(read_verified_prefix(io.BytesIO(raw), key.public_key(), run, cut_head, final_head=w.head)) == 1
    with pytest.raises(ValueError, match='OPPORTUNITY_LEDGER_HEAD'):
        read_verified_prefix(io.BytesIO(raw), key.public_key(), run, cut_head)
    broken = raw.replace(b'a' * 64, b'b' * 64, 1)
    with pytest.raises(ValueError, match='OPPORTUNITY_LEDGER_LINK'):
        read_verified_prefix(io.BytesIO(broken), key.public_key(), run, w.head)
    with pytest.raises(ValueError, match='OPPORTUNITY_LEDGER_LINK'):
        read_verified_prefix(io.BytesIO(broken), key.public_key(), run, cut_head, final_head=w.head)


def test_missing_open_duplicate_and_unfinished_all_do_not_become_known(tmp_path):
    run, op = str(uuid4()), str(uuid4())
    key = Ed25519PrivateKey.generate()
    with (tmp_path / 'partial.jsonl').open('xb') as output:
        w = WitnessJournal(output, key, run, NOW, NOW + timedelta(minutes=1))
        with pytest.raises(ValueError, match='OPPORTUNITY_MISSING_OPEN'):
            w.append(frame(run, 'AUTH', op, 'INTERRUPTED'))
        w.append(frame(run, 'AUTH', op))
        with pytest.raises(ValueError, match='OPPORTUNITY_DUPLICATE_OR_WINDOW'):
            w.append(frame(run, 'AUTH', op))
        assert w.snapshot()['unresolved'] == 1
        assert w.snapshot()['time_trust'] == 'CLOCK_UNVERIFIED'


def test_independent_reader_pins_signed_tip_and_detects_snapshot_tampering(monkeypatch, tmp_path):
    from cryptography.exceptions import InvalidSignature

    monkeypatch.setattr('sentinel_dataset_v2.opportunity_observer.os.geteuid', lambda: 31886, raising=False)
    run, op = str(uuid4()), str(uuid4())
    key = Ed25519PrivateKey.generate()
    p = tmp_path / 'independent.jsonl'
    with p.open('xb') as output:
        journal = WitnessJournal(output, key, run, NOW, NOW + timedelta(minutes=1))
        journal.append(frame(run, 'AUTH', op))
        snapshot = journal.signed_snapshot()
        before = verify_snapshot(snapshot, key.public_key(), run, 31886)
        journal.append(frame(run, 'AUTH', op, 'MISSED'))
        after = verify_snapshot(journal.signed_snapshot(), key.public_key(), run, 31886)
    assert before['next_sequence']['AUTH'] == after['next_sequence']['AUTH'] == 2
    assert before['unresolved'] == 1 and after['unresolved'] == 0
    assert before['head_sha256'] != after['head_sha256']
    with p.open('rb') as stream:
        rows = read_verified_prefix(stream, key.public_key(), run, before['head_sha256'],
                                    final_head=after['head_sha256'])
    assert [row['phase'] for row in rows] == ['OPEN']
    live = p.read_bytes() + b'partial-next-write'
    assert read_verified_prefix(io.BytesIO(live), key.public_key(), run, before['head_sha256'],
                                final_head=after['head_sha256'], permit_live_tail=True) == rows
    with pytest.raises(ValueError, match='OPPORTUNITY_LEDGER_TRUNCATED'):
        read_verified_prefix(io.BytesIO(live), key.public_key(), run, before['head_sha256'],
                             final_head=after['head_sha256'])
    with pytest.raises(ValueError, match='OPPORTUNITY_SNAPSHOT_BINDING'):
        verify_snapshot(snapshot, key.public_key(), run, 31885)
    tampered = json.loads(snapshot)
    tampered['snapshot']['unresolved'] = 0
    with pytest.raises(InvalidSignature):
        verify_snapshot(canonical_bytes(tampered), key.public_key(), run, 31886)


def test_uncertain_commit_disables_more_writes(monkeypatch, tmp_path):
    run = str(uuid4())
    key = Ed25519PrivateKey.generate()
    with (tmp_path / 'fault.jsonl').open('xb') as output:
        w = WitnessJournal(output, key, run, NOW, NOW + timedelta(minutes=1))
        def failed_force(_):
            raise OSError('FAULT')
        monkeypatch.setattr('sentinel_dataset_v2.opportunity_observer.os.fsync', failed_force)
        with pytest.raises(OSError, match='FAULT'):
            w.append(frame(run, 'AUTH', str(uuid4())))
        with pytest.raises(ValueError, match='OPPORTUNITY_RUN_OR_JOURNAL'):
            w.append(frame(run, 'AUTH', str(uuid4())))
        assert w.snapshot()['failed']


@pytest.mark.parametrize(('source', 'phase'), [('AUTH', 'BOUND'), ('SYSTEM_RESOURCE', 'PARTIAL')])
def test_identity_requires_the_same_native_kafka_and_sealed_bytes(tmp_path, source, phase):
    run, op, event = (str(uuid4()) for _ in range(3))
    key = Ed25519PrivateKey.generate()
    original = {'telemetry_source': source, 'event_id': event, 'event_time': AT}
    wire = canonical_bytes(original)
    wire_sha = sha256(wire).hexdigest()
    canonical = {**original, 'collection_run_id': run, 'ingest_time': AT, 'source_payload_sha256': canonical_sha256(original)}
    stored = canonical_bytes(canonical) + b'\n'
    p = tmp_path / 'link.jsonl'
    with p.open('xb') as output:
        w = WitnessJournal(output, key, run, NOW, NOW + timedelta(minutes=1))
        w.append(frame(run, source, op))
        w.append(frame(run, source, op, phase, event, wire_sha if phase == 'BOUND' else '-'))
    data = p.read_bytes()
    bindings = IntakeBindings(run, 'scope', 'schema', 'manifest', 'sums', {})
    sealed = SealedIntake((CanonicalTelemetryEvent(run, source, event, NOW, NOW, 'OBSERVED', {},
                          original, canonical_sha256(original)),), {}, bindings, 0, (), tmp_path, tmp_path)
    enc = lambda raw: b64encode(raw).decode('ascii')
    producer = NativeEmission(({'binding': {'runId':run, 'role':'PRODUCER', 'writer':'one'}, 'kind':'MATERIAL',
                  'source':source, 'data':{'original_base64':enc(wire)}},), AT, '', '')
    common = {'binding':{'runId':run, 'role':'COLLECTOR', 'writer':'two'}, 'known_at':AT}
    collector = NativeEmission((
        {**common,'kind':'STORED','data':{'canonical_base64':enc(stored),'durable_at':AT}},
        {**common,'kind':'NATIVE','native':{'phase':'STORE_DURABLE','header_run_id':run,'event_id':event,
            'telemetry_source':source,'topic':TOPICS[source],'partition':0,'offset':5,
            'received_bytes_sha256':wire_sha,'data':{'file_sha256':sha256(stored).hexdigest()}}}
    ), AT, '', '')
    position = (TOPICS[source],0,5)
    def audit(broker):
        return audit_links(io.BytesIO(data),key.public_key(),w.head,producer,broker,collector,sealed)
    assert audit({position:wire_sha})['sources'][source]['linked'] == 1
    assert audit({position:wire_sha})['sources'][source][phase.lower()] == 1
    assert audit({})['sources'][source]['unlinked'] == 1
    assert audit({position:wire_sha})['cutoff_completeness'] == 'UNKNOWN'
    with pytest.raises(ValueError, match='OPPORTUNITY_WIRE_CONFLICT'):
        audit({position:'0'*64})


@pytest.mark.parametrize(('view', 'seconds'), [('CONTEXT', 0), ('TARGET', 180)])
def test_precommit_time_preserves_each_cut_and_refuses_uncertainty(tmp_path, view, seconds):
    run, op = str(uuid4()), str(uuid4())
    key = Ed25519PrivateKey.generate()
    p = tmp_path / 'timed.jsonl'
    with p.open('xb') as output:
        w = WitnessJournal(output, key, run, NOW, NOW + timedelta(minutes=1))
        w.append(frame(run, 'AUTH', op))
        commit_head = w.head
        w.append(frame(run, 'AUTH', op, 'INTERRUPTED'))
    cutoff = NOW + timedelta(seconds=seconds)
    before = cutoff - timedelta(milliseconds=20)
    def audit(bounds, precommit=before):
        return audit_precommitted_times(io.BytesIO(p.read_bytes()), key.public_key(), run, commit_head,
                                        final_head=w.head, decision=NOW, view=view, precommit_durable_upper=precommit,
                                        authenticated_clock_bounds=lambda _: bounds)
    positive = audit((before - timedelta(milliseconds=3), before))
    assert positive['sources']['AUTH'] == {'durable_by_cutoff': 1, 'unknown': 0}
    assert positive['cutoff'] == cutoff.isoformat()
    assert positive['cutoff_completeness'] == 'UNKNOWN'
    assert audit((before, cutoff + timedelta(milliseconds=1)))['sources']['AUTH']['unknown'] == 1
    with pytest.raises(ValueError, match='OPPORTUNITY_PRECOMMIT_LATE'):
        audit((before, before), cutoff + timedelta(milliseconds=1))
