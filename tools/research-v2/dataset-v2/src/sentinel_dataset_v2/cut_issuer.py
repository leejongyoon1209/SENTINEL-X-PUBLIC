"""Explicit offline issuer INTERFACE; no keys, clock service or live activation.

All observations/pins come from the independently deployed observers. Signer
callbacks are external capabilities, not authority discovered from a root/file.
Synthetic tests implement them with fixed test vectors. No real issuer is bound.
"""
from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any, Protocol

from .canonical import canonical_bytes, canonical_sha256, format_utc
from .cut_custody import (
    NATIVE_VERSION,
    ROLES,
    CustodyPolicy,
    IndependentCutVerifier,
    SegmentInput,
    authenticate,
    signature_backend,
)
from .journal_coverage import ExistingJournalCoverage
from .journal_segments import sha
from .native_segment_export import NativeExportRef, legacy_projection_rows, verify_native_export
from .reduction import ReductionSlot
from .sealed import require


class IndependentRolePort(Protocol):
    """External role derives facts from ITS OWN original storage/clock.

    It must not be a generic sign-arbitrary-bytes endpoint. Neither a private key
    nor an authoritative health/completeness assertion is sent in the request.
    No operational port implementation is supplied by this offline module.
    """
    def observe_cut(self, request: bytes) -> bytes: ...


class IndependentCustodyPort(Protocol):
    """Independently witnesses persistence/as-of availability, not role flags."""
    def observe_persistence(self, request: bytes,
                            cuts: tuple[bytes, bytes, bytes]) -> bytes: ...


def collect_offline_cut(provider: ExistingJournalCoverage, slot: ReductionSlot,
                        policy: CustodyPolicy, policy_sha256: str,
                        ports: Mapping[str, IndependentRolePort], custody: IndependentCustodyPort,
                        segments: dict[str, SegmentInput]) -> tuple[bytes, bytes, bytes, bytes]:
    """Coordinator holds no signing capabilities and supplies no observed state.

    Physical separation, independent storage and clock attestation remain external
    prerequisites. Calling three local objects is not proof of those prerequisites.
    Actual transport, deployment and operational key issuance are not implemented.
    """
    require(set(ports) == set(ROLES[:3]), 'ISSUER_ROLE_PORTS_REQUIRED')
    require(policy.independence_attested and policy.attestation_sha256 is not None,
            'ISSUER_INDEPENDENT_POLICY_REQUIRED')
    preflight = IndependentCutVerifier(provider, policy, policy_sha256, (), segments)
    signature_backend()
    provider._validate_causal_slot(slot)
    request = canonical_bytes({'version': NATIVE_VERSION,
        'request_kind': 'INDEPENDENT_ORIGINAL_OBSERVATION_REQUIRED',
        'slot_binding': slot.binding(), 'input_inventory_sha256': provider.evidence_sha256,
        'start': format_utc(slot.start), 'end': format_utc(slot.end),
        'cutoff': format_utc(slot.cutoff), 'source': slot.source, 'view': slot.view.value,
        'scope': slot.scope, 'run_id': provider.bindings.collection_run_id})
    valid_cuts: list[bytes] = []
    for index, role in enumerate(ROLES[:3]):
        raw = ports[role].observe_cut(request)
        value = authenticate(raw, policy.roles[index])
        require(value.get('role') == role, 'ISSUER_ROLE_SIGNATURE_BINDING')
        preflight.validate_role_header(value, index, slot, NATIVE_VERSION, slot.cutoff)
        valid_cuts.append(raw)
    role_cuts = (valid_cuts[0], valid_cuts[1], valid_cuts[2])
    receipt = custody.observe_persistence(request, role_cuts)
    record = (*role_cuts, receipt)
    verified = IndependentCutVerifier(provider, policy, policy_sha256, (record,), segments)
    require(bool(verified(slot, provider.evidence_sha256)), 'ISSUER_ASOF_CUSTODY_REQUIRED')
    return record


@dataclass(frozen=True)
class IndependentObservation:
    role: str
    start: datetime
    through: datetime
    generated_at: datetime
    state: str
    failure_times: tuple[datetime, ...]
    attempts_sha256: str
    events_sha256: str
    # Independently witnessed original native export and exact derived view.
    native_export_sha256: str | None
    projection_sha256: str | None


def issue_offline_cut(provider: ExistingJournalCoverage, slot: ReductionSlot,
                      policy: CustodyPolicy, policy_sha256: str,
                      native_exports: Mapping[str, NativeExportRef],
                      observations: Mapping[str, IndependentObservation],
                      durable_at: datetime, known_at: datetime,
                      signers: Mapping[str, Callable[[bytes], bytes]],
                      ) -> tuple[bytes, bytes, bytes, bytes]:
    """Synthetic fixture builder for the role-port interface; not a live issuer.

    Live integration must use collect_offline_cut and independently observing role
    ports; sharing these four generic signer callbacks is NOT independent custody.
    A role/clock assertion is not generated from event counts. Missing independent
    observations fail before any signer callback. A long >4096 native stream
    cannot impersonate a bounded legacy P1/P2 projection: this interface refuses
    that case until its own explicitly defined bounded-cut mapper is provided.
    """
    require(canonical_sha256(asdict(policy)) == policy_sha256
            and policy.independence_attested and policy.attestation_sha256 is not None,
            'ISSUER_INDEPENDENT_POLICY_REQUIRED')
    require(set(signers) == set(ROLES) and set(observations) == set(ROLES[:3])
            and set(native_exports) == set(ROLES[:2]), 'ISSUER_INDEPENDENT_INPUTS_REQUIRED')
    signature_backend()
    provider._validate_causal_slot(slot)
    # Reuse the actual trust-policy/incarnation gate before any signer capability.
    IndependentCutVerifier(provider, policy, policy_sha256, (), {})
    require(slot.end <= durable_at <= known_at <= slot.cutoff, 'ISSUER_CUSTODY_TIME')
    native = provider.native_cut_inputs()
    binding = {'slot_binding': slot.binding(), 'input_inventory_sha256': provider.evidence_sha256,
               'run_id': provider.bindings.collection_run_id, 'tenant_id': slot.tenant,
               'source': slot.source, 'view': slot.view.value, 'scope': slot.scope,
               'epochs': provider.bindings.pseudonym_epochs, 'start': format_utc(slot.start),
               'end': format_utc(slot.end), 'cutoff': format_utc(slot.cutoff)}
    payloads: list[dict[str, Any]] = []
    receipt_observations: dict[str, Any] = {}
    for index, role in enumerate(ROLES[:3]):
        observed = observations[role]
        require(observed.role == role and observed.start <= slot.start
                and slot.end <= observed.through <= observed.generated_at <= durable_at
                and observed.state in {'ACTIVE', 'FAILED', 'INTERRUPTED', 'UNKNOWN'},
                'ISSUER_OBSERVATION_TIME_OR_STATE')
        require(all(slot.start <= t < slot.end for t in observed.failure_times)
                and bool(observed.failure_times) == (observed.state == 'FAILED'),
                'ISSUER_FAILURE_BINDING')
        attempt_rows = native[2]['attempts'] if index == 0 else (
            native[1]['dispositions'] if index == 1 else native[3]['intervals'])
        require(observed.attempts_sha256 == canonical_sha256(attempt_rows)
                and observed.events_sha256 == canonical_sha256([list(x) for x in slot.identities()]),
                'ISSUER_OBSERVATION_INVENTORY')
        head = None
        if role != 'BROKER':
            ref = native_exports[role]
            exported = verify_native_export(ref.root, ref.name, ref.sha256, ref.spec, ref.limits)
            rows, projection_sha = legacy_projection_rows(exported)
            require(ref.spec.role == role and ref.spec.segment_binding()['scope_sha256'] == slot.scope
                    and rows == provider.native_segment_records(role)
                    and exported.summary.sealed_at <= observed.generated_at
                    and exported.exported_at <= observed.generated_at
                    and ref.sha256 == observed.native_export_sha256
                    and projection_sha == observed.projection_sha256, 'ISSUER_NATIVE_EXPORT_BINDING')
            head = exported.summary.head
        else:
            require(observed.native_export_sha256 is None and observed.projection_sha256 is None,
                    'ISSUER_BROKER_EXPORT')
        payloads.append({'version': NATIVE_VERSION, 'role': role, 'binding': binding,
                         'native_sha256': canonical_sha256(native[(0, 1, 3)[index]]),
                         'generated_at': format_utc(observed.generated_at),
                         'observed_through': format_utc(observed.through), 'journal_head': head,
                         'state': observed.state, 'failure_times':
                         [format_utc(t) for t in observed.failure_times],
                         'identities': [list(x) for x in slot.identities()],
                         'native_export_sha256': observed.native_export_sha256,
                         'projection_sha256': observed.projection_sha256})
        receipt_observations[role] = {
            'from': format_utc(observed.start), 'through': format_utc(observed.through),
            'state': observed.state, 'attempts_sha256': observed.attempts_sha256,
            'failures_sha256': canonical_sha256([format_utc(t) for t in observed.failure_times]),
            'events_sha256': observed.events_sha256,
            'native_export_sha256': observed.native_export_sha256,
            'projection_sha256': observed.projection_sha256}

    def sign(role: str, payload: dict[str, Any]) -> bytes:
        signature = signers[role](canonical_bytes(payload))
        envelope = canonical_bytes({'payload': payload,
                                    'signature': base64.b64encode(signature).decode('ascii')})
        authenticate(envelope, policy.roles[ROLES.index(role)])
        return envelope

    cuts = tuple(sign(role, payload) for role, payload in zip(ROLES[:3], payloads, strict=True))
    custody = {'version': NATIVE_VERSION, 'role': 'CUSTODIAN', 'slot_binding': slot.binding(),
               'cut_sha256': [sha(raw) for raw in cuts], 'durable_at': format_utc(durable_at),
               'known_at': format_utc(known_at), 'attestation_sha256': policy.attestation_sha256,
               'observations': receipt_observations}
    return cuts[0], cuts[1], cuts[2], sign('CUSTODIAN', custody)
