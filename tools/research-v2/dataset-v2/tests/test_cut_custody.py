"""Synthetic signatures/custody; actual local validators and coverage adapter."""

from __future__ import annotations

import base64
import importlib
import json
from dataclasses import asdict, replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_journal_coverage import PREFLIGHT, inputs
from test_journal_intervals import provider_and_slot

from sentinel_dataset_v2.canonical import canonical_bytes, canonical_sha256, format_utc
from sentinel_dataset_v2.constants import Availability, ViewType
from sentinel_dataset_v2.cut_custody import (
    ROLES,
    VERSION,
    CustodyPolicy,
    SegmentInput,
    TrustRole,
    attach_cut_verifier,
)
from sentinel_dataset_v2.feature_reducers import reduce_feature
from sentinel_dataset_v2.journal_segments import SegmentLimits, SegmentWriter, sha
from sentinel_dataset_v2.sealed import AssemblyError


@pytest.fixture(autouse=True)
def preflight(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(PREFLIGHT))


def prepared(tmp_path: Path, *, empty: bool = False, target: bool = False,
             native_journals: bool = False, early_fence: bool = False,
             unhealthy_source: bool = False) -> Any:
    provider, s, _ = provider_and_slot(tmp_path, empty=empty, target=target)
    # Per-cut snapshots must already exist by cutoff; the generic older test
    # fixture deliberately has a later full-run snapshot. Make a NEW synthetic
    # input directory, retaining that original fixture unchanged.
    data = {p.name: json.loads(p.read_bytes()) for p in (tmp_path / 'original-evidence').iterdir()}
    from p1_producer import digest

    from sentinel_dataset_v2.journal_coverage import ExistingJournalCoverage
    for obj in data.values():
        obj['scope']['snapshot_at'] = format_utc(s.cutoff)
    scope_sha = digest(data['producer.json']['scope'])

    def rebind(value: Any) -> None:
        if isinstance(value, dict):
            if 'scope_sha256' in value:
                value['scope_sha256'] = scope_sha
            for v in value.values():
                rebind(v)
        elif isinstance(value, list):
            for v in value:
                rebind(v)
    for obj in data.values():
        rebind(obj)
    data['producer.json']['anchor_sha256'] = digest(data['producer-anchor.json'])
    data['collector.json']['anchor_sha256'] = digest(data['broker-anchor.json'])
    if native_journals:
        b1 = importlib.import_module('b1_synthetic')
        b2 = importlib.import_module('b2_synthetic')
        p, pa, _ = b1.interval_fixture() if unhealthy_source else b1.fixture()
        c, _, _ = b2.fixture()
        for obj in (p, pa, c):
            obj['scope'] = json.loads(json.dumps(data['producer.json']['scope']))
            rebind(obj)
        p['journal'][-1]['at'] = format_utc(
            s.end - timedelta(microseconds=1) if early_fence else s.end)
        if unhealthy_source:
            p['journal'][0]['transition'] = 'DEACTIVATED'
        desired = data['collector.json']['canonical'][0]
        wire = data['collector.json']['dispositions'][0]['received_bytes_sha256']

        def align(value: Any) -> None:
            if isinstance(value, dict):
                for key in ('telemetry_source', 'event_id', 'event_time', 'topic'):
                    if key in value:
                        value[key] = desired[key]
                if 'received_bytes_sha256' in value:
                    value['received_bytes_sha256'] = wire
                for v in value.values():
                    align(v)
            elif isinstance(value, list):
                for v in value:
                    align(v)
        align(c)
        ca, snapshots = b2.observer_assumptions(c)
        data = {'producer.json': p, 'producer-anchor.json': pa,
                'producer-cut.json': b1.cut_for(p), 'collector.json': c,
                'broker-anchor.json': ca, 'collector-snapshots.json': snapshots}
    provider = ExistingJournalCoverage(tmp_path / 'per-cut-originals',
        inputs(tmp_path / 'per-cut-originals', data), provider.bindings,
        decision_time=provider.times.decision_time)
    # Fixed synthetic keys in memory only, never production PKI/authority.
    keys = [Ed25519PrivateKey.from_private_bytes(bytes([i + 1]) * 32) for i in range(4)]
    policy = CustodyPolicy(tuple(TrustRole(role.lower(), role.lower() + '-domain',
                          key.public_key().public_bytes_raw().hex())
                          for role, key in zip(ROLES, keys, strict=True)),
                          format_utc(s.start), format_utc(s.cutoff + timedelta(days=1)),
                          True, 'a' * 64, ('b' * 64, 'b' * 64))
    native = provider.native_cut_inputs()
    segments = {}
    heads = {}
    for role in ROLES[:2]:
        binding = {'scope_sha256': s.scope, 'stream_id': role.lower(),
                   'incarnation_sha256': 'b' * 64, 'role': role}
        root = tmp_path / role.lower()
        limits = SegmentLimits(rows=2)
        writer = SegmentWriter(root, binding, limits, s.start)
        for row in provider.native_segment_records(role):
            writer.append(canonical_bytes(row), s.end)
        heads[role] = writer.finish(s.end)
        segments[role] = SegmentInput(root, binding, limits)
    binding = {
        'slot_binding': s.binding(), 'input_inventory_sha256': provider.evidence_sha256,
        'run_id': provider.bindings.collection_run_id, 'tenant_id': s.tenant,
        'source': s.source, 'view': s.view.value, 'scope': s.scope,
        'epochs': provider.bindings.pseudonym_epochs, 'start': format_utc(s.start),
        'end': format_utc(s.end), 'cutoff': format_utc(s.cutoff),
    }
    payloads = [{
        'version': VERSION, 'role': role, 'binding': binding,
        'native_sha256': canonical_sha256(native[pos]),
        'generated_at': format_utc(s.cutoff), 'observed_through': format_utc(s.end),
        'journal_head': heads.get(role), 'state': 'ACTIVE', 'failure_times': [],
        'identities': [list(x) for x in s.identities()],
    } for role, pos in zip(ROLES[:3], (0, 1, 3), strict=True)]

    def signed() -> tuple[bytes, bytes, bytes, bytes]:
        def sign(value: dict[str, Any], index: int) -> bytes:
            return canonical_bytes({'payload': value, 'signature': base64.b64encode(
                keys[index].sign(canonical_bytes(value))).decode()})
        cuts = [sign(value, i) for i, value in enumerate(payloads)]
        receipt = {'version': VERSION, 'role': 'CUSTODIAN', 'slot_binding': s.binding(),
                   'cut_sha256': [sha(x) for x in cuts], 'durable_at': times['durable'],
                   'known_at': times['known'], 'attestation_sha256': policy.attestation_sha256,
                   'observations': {role: {'from': format_utc(s.start),
                       'through': format_utc(s.end), 'state': payloads[i]['state'],
                       'events_sha256': canonical_sha256(payloads[i]['identities']),
                       'failures_sha256': canonical_sha256(payloads[i]['failure_times']),
                       'attempts_sha256': canonical_sha256(native[2]['attempts'] if i == 0
                           else native[1]['dispositions'] if i == 1 else native[3]['intervals'])}
                       for i, role in enumerate(ROLES[:3])}}
        return (*cuts, sign(receipt, 3))

    times = {'durable': format_utc(s.cutoff), 'known': format_utc(s.cutoff)}
    return provider, s, policy, segments, payloads, times, signed


@pytest.mark.parametrize('empty', [False, True])
def test_authenticated_normal_empty_real_adapter(tmp_path: Path, empty: bool) -> None:
    p, s, policy, segments, _, _, signed = prepared(tmp_path, empty=empty)
    attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (signed(),), segments)
    assert p(s).state == (Availability.OBSERVED_EMPTY if empty else Availability.OBSERVED)
    assert reduce_feature(0 if empty else 4, s, coverage=p).value == (0 if empty else 1)
    assert not p(s).sampler_support_complete
    assert p.report['producer']['authenticity'] == 'EXTERNALLY_UNVERIFIED'


@pytest.mark.parametrize('empty', [False, True])
def test_real_b1_b2_projection_cut_segment_path(tmp_path: Path, empty: bool) -> None:
    p, s, policy, segments, _, _, signed = prepared(tmp_path, empty=empty, native_journals=True)
    attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (signed(),), segments)
    assert p.report['b1']['status'] == 'LOCAL_MAPPING_RECOMPUTED'
    assert p.report['b2']['local_mapping'] == 'LOCAL_RECOMPUTED'
    assert p(s).state == (Availability.OBSERVED_EMPTY if empty else Availability.OBSERVED)


def test_permanent_fence_cannot_be_relabelled_active_interval(tmp_path: Path) -> None:
    p, s, policy, segments, _, _, signed = prepared(tmp_path, native_journals=True, early_fence=True)
    attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (signed(),), segments)
    with pytest.raises(AssemblyError, match='SOURCE_ALREADY_FENCED'):
        p(s)


def test_original_health_failure_cannot_be_signed_away(tmp_path: Path) -> None:
    p, s, policy, segments, _, _, signed = prepared(
        tmp_path, empty=True, native_journals=True, unhealthy_source=True)
    attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (signed(),), segments)
    with pytest.raises(AssemblyError, match='NATIVE_HEALTH_CONTRADICTION'):
        p(s)


@pytest.mark.parametrize('state,expected', [
    ('FAILED', Availability.FAILED_COLLECTION), ('INTERRUPTED', Availability.UNKNOWN),
    ('UNKNOWN', Availability.UNKNOWN),
])
def test_collection_failure_vs_interruption(tmp_path: Path, state: str, expected: Any) -> None:
    p, s, policy, segments, cuts, _, signed = prepared(tmp_path)
    cuts[0]['state'] = state
    if state == 'FAILED':
        cuts[0]['failure_times'] = [format_utc(s.start)]
    attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (signed(),), segments)
    assert p(s).state == expected


@pytest.mark.parametrize('case', [
    'signature', 'missing-anchor', 'scope', 'epoch', 'view', 'source', 'run',
    'native-hash', 'event-hash', 'before-durable', 'before-generated',
    'segment-head', 'segment-native-tamper', 'observed-through', 'future-failure',
])
def test_negative_custody_boundaries(tmp_path: Path, case: str) -> None:
    p, s, policy, segments, cuts, times, signed = prepared(tmp_path)
    if case in {'scope', 'source', 'run', 'view'}:
        key = 'run_id' if case == 'run' else case
        cuts[0]['binding'] = dict(cuts[0]['binding'])
        cuts[0]['binding'][key] = 'WRONG'
    elif case == 'epoch':
        cuts[0]['binding'] = {**cuts[0]['binding'], 'epochs': {}}
    elif case == 'native-hash':
        cuts[0]['native_sha256'] = 'f' * 64
    elif case == 'event-hash':
        cuts[0]['identities'] = []
    elif case == 'before-durable':
        times['durable'] = format_utc(s.start)
    elif case == 'before-generated':
        cuts[0]['generated_at'] = format_utc(s.end + timedelta(microseconds=1))
    elif case == 'observed-through':
        cuts[0]['observed_through'] = format_utc(s.end - timedelta(microseconds=1))
    elif case == 'future-failure':
        cuts[0]['state'] = 'FAILED'
        cuts[0]['failure_times'] = [format_utc(s.end)]
    elif case == 'segment-head':
        cuts[0]['journal_head'] = '0' * 64
    elif case == 'segment-native-tamper':
        path = segments['PRODUCER'].root / 'segment-0000.jsonl'
        path.write_bytes(path.read_bytes() + b'{}\n')
    record = signed()
    if case == 'signature':
        obj = json.loads(record[0]); obj['payload']['state'] = 'UNKNOWN'
        record = (canonical_bytes(obj), *record[1:])
    elif case == 'missing-anchor':
        record = record[:3]  # type: ignore[assignment]
    with pytest.raises((AssemblyError, ValueError)):
        attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (record,), segments)
        p(s)


@pytest.mark.parametrize('target', [False, True])
def test_cutoff_boundary_no_future_retroactivity(tmp_path: Path, target: bool) -> None:
    p, s, policy, segments, cuts, times, signed = prepared(tmp_path, target=target)
    times['durable'] = times['known'] = format_utc(s.cutoff)
    record = signed()
    attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (record,), segments)
    assert p(s).state == Availability.OBSERVED
    times['known'] = format_utc(s.cutoff + timedelta(microseconds=1))
    cuts[0]['state'] = 'FAILED'; cuts[0]['failure_times'] = [format_utc(s.start)]
    attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (signed(),), segments)
    assert p(s).state == Availability.UNKNOWN
    attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (record, signed()), segments)
    assert p(s).state == Availability.OBSERVED


@pytest.mark.parametrize('case', ['not-attested', 'same-key', 'same-domain', 'policy-pin', 'missing'])
def test_independence_is_external_prerequisite(tmp_path: Path, case: str) -> None:
    p, s, policy, segments, _, _, signed = prepared(tmp_path)
    pin = canonical_sha256(asdict(policy))
    records = (signed(),)
    if case == 'not-attested':
        policy = replace(policy, independence_attested=False)
    elif case in {'same-key', 'same-domain'}:
        roles = list(policy.roles)
        field = 'public_key_hex' if case == 'same-key' else 'domain'
        roles[1] = replace(roles[1], **{field: getattr(roles[0], field)})
        policy = replace(policy, roles=tuple(roles))
    elif case == 'missing':
        records = ()
    if case != 'policy-pin':
        pin = canonical_sha256(asdict(policy))
    else:
        pin = 'f' * 64
    if case in {'same-key', 'same-domain', 'policy-pin'}:
        with pytest.raises(AssemblyError):
            attach_cut_verifier(p, policy, pin, records, segments)
    else:
        attach_cut_verifier(p, policy, pin, records, segments)
        assert p(s).state == Availability.UNKNOWN


def test_unsupported_service_stays_unknown(tmp_path: Path) -> None:
    p, s, policy, segments, _, _, signed = prepared(tmp_path)
    attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (signed(),), segments)
    assert p(replace(s, source='SYSTEM_RESOURCE', view=ViewType.SERVICE)).state == Availability.UNKNOWN


@pytest.mark.parametrize('case', ['missing', 'attempts', 'span', 'state', 'known-before-durable'])
def test_independent_observer_is_required(tmp_path: Path, case: str) -> None:
    p, s, policy, segments, _, _, signed = prepared(tmp_path)
    record = signed()
    custody = json.loads(record[3])['payload']
    if case == 'missing':
        custody['observations'] = {}
    elif case == 'known-before-durable':
        custody['known_at'] = format_utc(s.start)
    else:
        obs = custody['observations']['PRODUCER']
        obs[{'attempts': 'attempts_sha256', 'span': 'from', 'state': 'state'}[case]] = (
            'f' * 64 if case == 'attempts' else format_utc(s.end) if case == 'span' else 'UNKNOWN')
    key = Ed25519PrivateKey.from_private_bytes(bytes([4]) * 32)
    receipt = canonical_bytes({'payload': custody, 'signature': base64.b64encode(
        key.sign(canonical_bytes(custody))).decode()})
    attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)),
                        ((*record[:3], receipt),), segments)
    with pytest.raises(AssemblyError):
        p(s)


def test_missing_crypto_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import sentinel_dataset_v2.cut_custody as module
    p, s, policy, segments, _, _, signed = prepared(tmp_path)
    attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (signed(),), segments)
    original = module.importlib.import_module

    def missing(name: str):
        if name.startswith('cryptography'):
            raise ImportError('synthetic missing dependency')
        return original(name)
    monkeypatch.setattr(module.importlib, 'import_module', missing)
    with pytest.raises(AssemblyError, match='CUT_CRYPTO_UNAVAILABLE'):
        p(s)


def test_future_native_snapshot_is_not_usable_by_cutoff(tmp_path: Path) -> None:
    p, s, policy, segments, _, _, signed = prepared(tmp_path)
    verifier = attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (signed(),), segments)
    # Simulate a coherent, signed but internally impossible publication time.
    verifier.native[0]['scope']['snapshot_at'] = format_utc(s.cutoff + timedelta(seconds=1))
    with pytest.raises(AssemblyError, match='NOT_YET_AVAILABLE'):
        p(s)


def test_segment_incarnation_mismatch_rejects(tmp_path: Path) -> None:
    p, s, policy, segments, _, _, signed = prepared(tmp_path)
    policy = replace(policy, incarnations=('c' * 64, 'b' * 64))
    attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (signed(),), segments)
    with pytest.raises(AssemblyError, match='SEGMENT_ROLE'):
        p(s)


def test_future_cut_content_cannot_rewrite_prior_verdict(tmp_path: Path) -> None:
    p, s, policy, segments, _, times, signed = prepared(tmp_path)
    before = signed()
    times['known'] = format_utc(s.cutoff + timedelta(seconds=1))
    future = signed()
    damaged = json.loads(future[0]); damaged['payload']['state'] = 'INVALID_FUTURE'
    future = (canonical_bytes(damaged), *future[1:])
    # The independent witness clock is authentic, but future cut contents are not
    # consulted for D. It cannot revoke or positively alter D's existing finding.
    attach_cut_verifier(p, policy, canonical_sha256(asdict(policy)), (before, future), segments)
    assert p(s).state == Availability.OBSERVED
