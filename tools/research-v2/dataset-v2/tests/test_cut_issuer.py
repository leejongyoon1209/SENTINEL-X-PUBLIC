"""Explicit independent observation/signature interfaces; synthetic, no key issuance."""
from __future__ import annotations

import base64
from copy import deepcopy
from dataclasses import asdict, replace
from datetime import timedelta
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_cut_custody import prepared
from test_journal_coverage import PREFLIGHT

from sentinel_dataset_v2.canonical import canonical_bytes, canonical_sha256, format_utc, parse_utc
from sentinel_dataset_v2.constants import Availability
from sentinel_dataset_v2.cut_custody import ROLES, SegmentInput, attach_cut_verifier
from sentinel_dataset_v2.cut_issuer import (
    IndependentObservation,
    collect_offline_cut,
    issue_offline_cut,
)
from sentinel_dataset_v2.journal_segments import SegmentLimits
from sentinel_dataset_v2.native_segment_export import (
    VERSIONS,
    NativeExportRef,
    NativeSegmentExport,
    NativeSpec,
    legacy_projection_rows,
    verify_native_export,
)
from sentinel_dataset_v2.sealed import AssemblyError


@pytest.fixture(autouse=True)
def preflight(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(PREFLIGHT))


def connected(tmp_path: Path, target=False, empty=False):
    provider, slot, policy, _, _, _, _ = prepared(tmp_path, target=target, empty=empty,
                                                native_journals=True)
    import p1_producer
    native = provider.native_cut_inputs()
    refs, segments, observations = {}, {}, {}
    for role in ROLES[:2]:
        spec = NativeSpec(role, 2, provider.bindings.collection_run_id,
                          p1_producer.digest(native[0]['scope']), slot.scope,
                          provider.bindings.schema_bundle_sha256, 'b' * 64, role.lower())
        limits = SegmentLimits(rows=3)
        writer = NativeSegmentExport(tmp_path / ('v2-' + role.lower()), spec, limits, slot.start)
        for row in deepcopy(provider.native_segment_records(role)):
            row['schema_version'] = VERSIONS[row['schema_version']]
            writer.append(canonical_bytes(row), parse_utc(row['at']))
        name, pin = writer.checkpoint(slot.cutoff)
        ref = NativeExportRef(writer.root, name, pin, spec, limits)
        refs[role] = ref
        segments[role] = SegmentInput(writer.root / 'segments', spec.segment_binding(), limits, ref)
        projection = legacy_projection_rows(verify_native_export(writer.root, name, pin, spec, limits))[1]
        observations[role] = IndependentObservation(role, slot.start, slot.end, slot.cutoff,
            'ACTIVE', (), canonical_sha256(native[2]['attempts'] if role == 'PRODUCER'
                                          else native[1]['dispositions']),
            canonical_sha256([list(x) for x in slot.identities()]), pin, projection)
    observations['BROKER'] = IndependentObservation('BROKER', slot.start, slot.end, slot.cutoff,
        'ACTIVE', (), canonical_sha256(native[3]['intervals']),
        canonical_sha256([list(x) for x in slot.identities()]), None, None)
    signers = {role: Ed25519PrivateKey.from_private_bytes(bytes([i + 1]) * 32).sign
               for i, role in enumerate(ROLES)}
    return provider, slot, policy, refs, segments, observations, signers


@pytest.mark.parametrize('target', [False, True])
@pytest.mark.parametrize('empty', [False, True])
def test_new_native_issuer_real_verifier_adapter(tmp_path: Path, target: bool, empty: bool) -> None:
    p, s, policy, refs, segments, observations, signers = connected(tmp_path, target, empty)
    pin = canonical_sha256(asdict(policy))
    record = issue_offline_cut(p, s, policy, pin, refs, observations, s.cutoff, s.cutoff, signers)
    attach_cut_verifier(p, policy, pin, (record,), segments)
    assert p(s).state == (Availability.OBSERVED_EMPTY if empty else Availability.OBSERVED)
    assert not p(s).sampler_support_complete


@pytest.mark.parametrize('case', ['missing', 'time', 'future', 'pin', 'projection', 'scope',
                                  'independence', 'events', 'future-export'])
def test_missing_or_bad_inputs_refuse_before_signing(tmp_path: Path, case: str) -> None:
    p, s, policy, refs, _, observations, _ = connected(tmp_path)
    known = s.cutoff
    if case == 'missing':
        observations.pop('BROKER')
    elif case == 'time':
        observations['PRODUCER'] = replace(observations['PRODUCER'], generated_at=s.start)
    elif case == 'future':
        known += timedelta(microseconds=1)
    elif case in {'pin', 'scope'}:
        ref = refs['PRODUCER']
        refs['PRODUCER'] = (replace(ref, sha256='f' * 64) if case == 'pin' else
                            replace(ref, spec=replace(ref.spec, native_scope_sha256='f' * 64)))
    elif case == 'independence':
        policy = replace(policy, independence_attested=False)
    elif case == 'future-export':
        import json

        from sentinel_dataset_v2.canonical import format_utc
        from sentinel_dataset_v2.journal_segments import sha
        ref = refs['PRODUCER']
        path = ref.root / 'exports' / ref.name
        value = json.loads(path.read_bytes())
        value['exported_at'] = format_utc(s.cutoff + timedelta(microseconds=1))
        raw = canonical_bytes(value); path.write_bytes(raw)
        refs['PRODUCER'] = replace(ref, sha256=sha(raw))
        observations['PRODUCER'] = replace(observations['PRODUCER'], native_export_sha256=sha(raw))
    else:
        observations['PRODUCER'] = replace(observations['PRODUCER'], **{
            'projection_sha256' if case == 'projection' else 'events_sha256': 'f' * 64})
    calls = []

    def forbidden(raw):
        calls.append(raw)
        raise AssertionError('SIGNER_MUST_NOT_BE_CALLED')
    with pytest.raises(AssemblyError):
        issue_offline_cut(p, s, policy, canonical_sha256(asdict(policy)), refs, observations,
                         s.cutoff, known, {role: forbidden for role in ROLES})
    assert calls == []


def test_wrong_signer_refuses(tmp_path: Path) -> None:
    p, s, policy, refs, _, observations, signers = connected(tmp_path)
    signers['PRODUCER'] = signers['COLLECTOR']
    with pytest.raises(AssemblyError, match='SIGNATURE_INVALID'):
        issue_offline_cut(p, s, policy, canonical_sha256(asdict(policy)), refs, observations,
                         s.cutoff, s.cutoff, signers)


def test_no_backend_refuses_before_signing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    p, s, policy, refs, _, observations, _ = connected(tmp_path)
    import sentinel_dataset_v2.cut_custody as module
    original = module.importlib.import_module

    def missing(name):
        if name.startswith('cryptography'):
            raise ImportError('synthetic missing crypto')
        return original(name)
    monkeypatch.setattr(module.importlib, 'import_module', missing)
    calls = []

    def forbidden(raw):
        calls.append(raw)
        raise AssertionError('SIGNER_CALLED_WITHOUT_BACKEND')
    with pytest.raises(AssemblyError, match='CUT_CRYPTO_UNAVAILABLE'):
        issue_offline_cut(p, s, policy, canonical_sha256(asdict(policy)), refs, observations,
                         s.cutoff, s.cutoff, {role: forbidden for role in ROLES})
    assert calls == []


def test_v2_future_custody_cannot_change_context(tmp_path: Path) -> None:
    import base64
    import json

    from sentinel_dataset_v2.canonical import format_utc
    p, s, policy, refs, segments, observations, signers = connected(tmp_path)
    pin = canonical_sha256(asdict(policy))
    before = issue_offline_cut(p, s, policy, pin, refs, observations, s.cutoff, s.cutoff, signers)
    future = json.loads(before[3])['payload']
    future['known_at'] = format_utc(s.cutoff + timedelta(microseconds=1))
    receipt = canonical_bytes({'payload': future, 'signature': base64.b64encode(
        signers['CUSTODIAN'](canonical_bytes(future))).decode()})
    attach_cut_verifier(p, policy, pin, ((*before[:3], receipt),), segments)
    assert p(s).state == Availability.UNKNOWN
    attach_cut_verifier(p, policy, pin, (before, (*before[:3], receipt)), segments)
    assert p(s).state == Availability.OBSERVED


def test_role_ports_never_receive_asserted_state_or_signing_keys(tmp_path: Path) -> None:
    p, s, policy, refs, segments, observations, signers = connected(tmp_path)
    pin = canonical_sha256(asdict(policy))
    fixed = issue_offline_cut(p, s, policy, pin, refs, observations, s.cutoff, s.cutoff, signers)
    requests = []

    class RolePort:
        def __init__(self, index):
            self.index = index

        def observe_cut(self, request):
            obj = json.loads(request)
            assert not {'state', 'complete', 'failure_times', 'private_key'} & obj.keys()
            requests.append(self.index)
            return fixed[self.index]

    class CustodyPort:
        def observe_persistence(self, request, cuts):
            assert cuts == fixed[:3]
            requests.append(3)
            return fixed[3]
    record = collect_offline_cut(p, s, policy, pin,
        {role: RolePort(i) for i, role in enumerate(ROLES[:3])}, CustodyPort(), segments)
    assert requests == [0, 1, 2, 3]
    attach_cut_verifier(p, policy, pin, (record,), segments)
    assert p(s).state == Availability.OBSERVED


@pytest.mark.parametrize(("fault", "message"), (
    ("late", "CUT_GENERATION_TIME"),
    ("wrong_run", "CUT_NATIVE_SCOPE_BINDING"),
    ("wrong_original", "CUT_NATIVE_SCOPE_BINDING"),
))
def test_signed_invalid_role_cut_never_reaches_custodian(tmp_path: Path, fault: str, message: str) -> None:
    provider, slot, policy, refs, segments, observations, signers = connected(tmp_path)
    pin = canonical_sha256(asdict(policy))
    valid = issue_offline_cut(provider, slot, policy, pin, refs, observations, slot.cutoff, slot.cutoff, signers)
    payload = json.loads(valid[0])["payload"]
    if fault == "late":
        payload["generated_at"] = format_utc(slot.cutoff + timedelta(microseconds=1))
    elif fault == "wrong_run":
        payload["binding"]["run_id"] = "another-run"
    else:
        payload["native_sha256"] = "0" * 64
    signature = signers["PRODUCER"](canonical_bytes(payload))
    claimed = canonical_bytes({"payload": payload, "signature": base64.b64encode(signature).decode("ascii")})

    class InvalidProducer:
        def observe_cut(self, _request: bytes) -> bytes:
            return claimed

    class UnexpectedPort:
        def observe_cut(self, _request: bytes) -> bytes:
            raise AssertionError("invalid producer must prevent downstream observation")

        def observe_persistence(self, _request: bytes, _cuts: tuple[bytes, bytes, bytes]) -> bytes:
            raise AssertionError("invalid producer must prevent custody issuance")

    other = UnexpectedPort()
    with pytest.raises(AssemblyError, match=message):
        collect_offline_cut(provider, slot, policy, pin,
                            {"PRODUCER": InvalidProducer(), "COLLECTOR": other, "BROKER": other}, other, segments)
