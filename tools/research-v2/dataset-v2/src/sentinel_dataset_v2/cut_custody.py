"""Offline authenticated interval cuts over unchanged local P1/P2 inputs.

Public trust policy is an OUT-OF-BAND application input, not read from evidence.
Distinct keys do not prove administrative independence. Positive findings also
require an explicitly attested independent observer/clock/storage arrangement.
No keys are generated, no remote service is contacted, no live proof is issued.
"""

from __future__ import annotations

import base64
import binascii
import importlib
import re
from dataclasses import asdict, dataclass
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any

from .canonical import canonical_bytes, canonical_sha256, format_utc, parse_utc
from .journal_coverage import ExistingJournalCoverage, VerifiedIntervalEvidence
from .journal_segments import SegmentLimits, decode, sha, verify_segments
from .native_segment_export import NativeExportRef, legacy_projection_rows, verify_native_export
from .reduction import ReductionSlot
from .sealed import require

ROLES = ("PRODUCER", "COLLECTOR", "BROKER", "CUSTODIAN")
ROLE_NATIVE_POSITIONS = (0, 1, 3)  # Producer, collector, independent broker anchor.
VERSION = "dv2-independent-cut-v1"
NATIVE_VERSION = "dv2-independent-cut-v2"


def _allowed_native(allowed: set[str], row: dict[str, Any]) -> bool:
    return canonical_sha256(row) in allowed


def _native_times(value: Any) -> tuple[str, ...]:
    """Recorded timestamps, excluding future planned scope interval endpoints."""
    keys = {'at', 'event_time', 'ingest_time', 'created_at', 'received_time', 'captured_at',
            'ingress_time', 'terminal_at', 'first_ingest_time'}
    if isinstance(value, dict):
        return tuple(v for k, v in value.items() if k in keys and v is not None) + tuple(
            t for v in value.values() for t in _native_times(v))
    if isinstance(value, list):
        return tuple(t for v in value for t in _native_times(v))
    return ()


@dataclass(frozen=True)
class TrustRole:
    principal: str
    domain: str
    public_key_hex: str


@dataclass(frozen=True)
class CustodyPolicy:
    roles: tuple[TrustRole, TrustRole, TrustRole, TrustRole]
    valid_from: str
    valid_until: str
    independence_attested: bool = False
    # This reference represents a separately reviewed deployment/clock/storage
    # attestation. Its truth cannot be established from candidate JSON alone.
    attestation_sha256: str | None = None
    incarnations: tuple[str, str] | None = None


@dataclass(frozen=True)
class SegmentInput:
    root: Path
    binding: dict[str, str]
    limits: SegmentLimits
    native_export: NativeExportRef | None = None


def signature_backend() -> tuple[Any, Any]:
    """Required by explicit issuers before invoking any signing capability."""
    try:
        ed = importlib.import_module("cryptography.hazmat.primitives.asymmetric.ed25519")
        errors = importlib.import_module("cryptography.exceptions")
    except ImportError:
        require(False, "CUT_CRYPTO_UNAVAILABLE")
        raise AssertionError("unreachable")
    return ed, errors


def authenticate(raw: bytes, trust: TrustRole) -> dict[str, Any]:
    require(len(raw) <= 2 * 1024 * 1024, "CUT_ENVELOPE_LIMIT")
    envelope = decode(raw)
    require(set(envelope) == {"payload", "signature"}, "CUT_ENVELOPE_SHAPE")
    ed, errors = signature_backend()
    try:
        key = ed.Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust.public_key_hex))
        key.verify(base64.b64decode(envelope["signature"], validate=True),
                   canonical_bytes(envelope["payload"]))
    except (ValueError, TypeError, binascii.Error, errors.InvalidSignature):
        require(False, "CUT_SIGNATURE_INVALID")
    require(type(envelope["payload"]) is dict, "CUT_PAYLOAD_SHAPE")
    return envelope["payload"]


class IndependentCutVerifier:
    """Callable for ExistingJournalCoverage's real interval-verifier boundary.

    The existing constructor must have already validated P1/P2 (and B1/B2 when
    present). Original native projections are hashed, not independently invented
    expectations. Custodian receipts cover exact signed cut bytes, durable time,
    known_at and segment heads. No global end-of-run totals are used as coverage.

    Cryptography is optional: absence FAILS CLOSED. Deployment must separately
    provision/pin this dependency and public policy; this module cannot self-trust
    an uploaded key/policy or prove physical independence from different strings.
    """

    def __init__(self, provider: ExistingJournalCoverage, policy: CustodyPolicy,
                 expected_policy_sha256: str,
                 records: tuple[tuple[bytes, bytes, bytes, bytes], ...],
                 segments: dict[str, SegmentInput]) -> None:
        require(canonical_sha256(asdict(policy)) == expected_policy_sha256, "CUT_TRUST_POLICY_PIN")
        require(type(records) is tuple and len(records) <= 128, "CUT_RECORD_LIMIT")
        require(all(type(record) is tuple and len(record) == 4
                    and all(type(raw) is bytes and len(raw) <= 2 * 1024 * 1024 for raw in record)
                    for record in records)
                and sum(len(raw) for record in records for raw in record) <= 16 * 1024 * 1024,
                "CUT_RECORD_LIMIT")
        self.policy = policy
        self.records = records
        self.segments = dict(segments)
        self.bindings = provider.bindings
        self.inventory = provider.evidence_sha256
        self.native = provider.native_cut_inputs()
        self.native_rows = {r: provider.native_segment_records(r) for r in ROLES[:2]}
        self.ready = provider._interval_inputs_present
        self.trusted = policy.independence_attested and policy.attestation_sha256 is not None
        if self.trusted:
            require(re.fullmatch(r"[0-9a-f]{64}", policy.attestation_sha256 or "") is not None
                    and policy.incarnations is not None and len(policy.incarnations) == 2
                    and all(re.fullmatch(r"[0-9a-f]{64}", x) for x in policy.incarnations),
                    "CUT_INDEPENDENCE_ATTESTATION")
            require(all(len({getattr(role, field) for role in policy.roles}) == 4
                        for field in ("principal", "domain", "public_key_hex")),
                    "CUT_INDEPENDENCE_NOT_ESTABLISHED")
        self.native_hashes = tuple(canonical_sha256(value) for value in self.native)

    def validate_role_header(self, cut: dict[str, Any], index: int, slot: ReductionSlot,
                             version: str, latest_creation: datetime) -> datetime:
        """Reject a signed claim for the wrong original, scope, or cutoff."""
        expected = {
            "slot_binding": slot.binding(), "input_inventory_sha256": self.inventory,
            "run_id": self.bindings.collection_run_id,
            "tenant_id": slot.tenant, "source": slot.source, "view": slot.view.value,
            "scope": slot.scope, "epochs": self.bindings.pseudonym_epochs,
            "start": format_utc(slot.start), "end": format_utc(slot.end),
            "cutoff": format_utc(slot.cutoff),
        }
        extra = {'native_export_sha256', 'projection_sha256'} if version == NATIVE_VERSION else set()
        require(set(cut) == {"version", "role", "binding", "native_sha256",
                             "generated_at", "observed_through", "journal_head",
                             "state", "failure_times", "identities"} | extra, "CUT_SHAPE")
        native_pos = ROLE_NATIVE_POSITIONS[index]
        require(cut["version"] == version and cut["role"] == ROLES[index]
                and cut["binding"] == expected
                and cut["native_sha256"] == self.native_hashes[native_pos], "CUT_NATIVE_SCOPE_BINDING")
        created = parse_utc(cut["generated_at"])
        through = parse_utc(cut["observed_through"])
        require(slot.end <= through <= created <= latest_creation, "CUT_GENERATION_TIME")
        require(parse_utc(self.policy.valid_from) <= created <= parse_utc(self.policy.valid_until),
                "CUT_TRUST_POLICY_TIME")
        native = self.native[native_pos]
        require(parse_utc(native['scope']['snapshot_at']) <= created, "CUT_NATIVE_SNAPSHOT_NOT_YET_AVAILABLE")
        require(all(parse_utc(t) <= created for t in _native_times(native)), 'CUT_NATIVE_RECORD_FROM_FUTURE')
        require(cut["state"] in {"ACTIVE", "FAILED", "INTERRUPTED", "UNKNOWN"}, "CUT_STATE")
        require(cut["identities"] == [list(x) for x in slot.identities()], "CUT_EVENT_IDENTITY")
        require(type(cut["failure_times"]) is list and len(cut["failure_times"]) <= 4096, "CUT_FAILURE_SHAPE")
        failures = [parse_utc(t) for t in cut["failure_times"]]
        require(all(slot.start <= t < slot.end and t <= created for t in failures)
                and bool(failures) == (cut["state"] == "FAILED"), "CUT_FAILURE_TIME")
        return created

    def __call__(self, slot: ReductionSlot, inventory: str
                 ) -> tuple[VerifiedIntervalEvidence, ...]:
        require(inventory == self.inventory, "CUT_INPUT_INVENTORY")
        if not self.ready or not self.trusted:
            return ()
        output: list[VerifiedIntervalEvidence] = []
        for record in self.records:
            require(type(record) is tuple and len(record) == 4, "CUT_RECORD_SHAPE")
            custody = authenticate(record[3], self.policy.roles[3])
            require(set(custody) == {"version", "role", "slot_binding", "cut_sha256",
                                    "durable_at", "known_at", "attestation_sha256", "observations"}
                    and custody["version"] in {VERSION, NATIVE_VERSION}
                    and custody["role"] == "CUSTODIAN"
                    and custody["attestation_sha256"] == self.policy.attestation_sha256,
                    "CUT_CUSTODY_SHAPE")
            known = parse_utc(custody["known_at"])
            require(parse_utc(self.policy.valid_from) <= known
                    <= parse_utc(self.policy.valid_until), "CUT_TRUST_POLICY_TIME")
            # Authenticate the witness clock before using it to exclude future
            # evidence. Future evidence never changes an earlier slot's verdict.
            if known > slot.cutoff:
                continue
            producer, collector, broker = (
                authenticate(raw, trust)
                for raw, trust in zip(record[:3], self.policy.roles[:3], strict=True)
            )
            require(custody["slot_binding"] == slot.binding()
                    and custody["cut_sha256"] == [sha(raw) for raw in record[:3]],
                    "CUT_CUSTODY_BINDING")
            durable = parse_utc(custody["durable_at"])
            require(slot.end <= durable <= known, "CUT_DURABLE_TIME")
            require(type(custody["observations"]) is dict
                    and set(custody["observations"]) == set(ROLES[:3]),
                    "CUT_INDEPENDENT_OBSERVATION_MISSING")
            version = custody['version']
            extra = {'native_export_sha256', 'projection_sha256'} if version == NATIVE_VERSION else set()
            for index, cut in enumerate((producer, collector, broker)):
                role = ROLES[index]
                native_pos = ROLE_NATIVE_POSITIONS[index]
                created = self.validate_role_header(cut, index, slot, version, durable)
                observation = custody['observations'][role]
                require(set(observation) == {'from', 'through', 'state', 'attempts_sha256',
                                             'failures_sha256', 'events_sha256'} | extra
                        and parse_utc(observation['from']) <= slot.start
                        and slot.end <= parse_utc(observation['through']) <= created
                        and observation['state'] == cut['state']
                        and observation['events_sha256'] == canonical_sha256(cut['identities'])
                        and observation['failures_sha256'] == canonical_sha256(cut['failure_times']),
                        'CUT_INDEPENDENT_OBSERVATION_BINDING')
                attempt_rows = (self.native[2]['attempts'] if role == 'PRODUCER'
                                else self.native[1]['dispositions'] if role == 'COLLECTOR'
                                else self.native[3]['intervals'])
                require(observation['attempts_sha256'] == canonical_sha256(attempt_rows),
                        'CUT_ATTEMPT_ACCOUNTING_BINDING')
                if role != "BROKER":
                    segment_input = self.segments.get(role)
                    require(segment_input is not None, "CUT_SEGMENT_CUSTODY")
                    assert segment_input is not None
                    require(segment_input.binding["role"] == role
                            and segment_input.binding['scope_sha256'] == slot.scope
                            and self.policy.incarnations is not None
                            and segment_input.binding['incarnation_sha256']
                            == self.policy.incarnations[native_pos], "CUT_SEGMENT_ROLE")
                    native_rows = self.native_rows[role]
                    if role == 'PRODUCER' and cut['state'] == 'ACTIVE':
                        require(all(parse_utc(r['at']) >= slot.end for r in native_rows
                                    if r.get('kind') == 'FENCE'), 'CUT_SOURCE_ALREADY_FENCED')
                        source_health = [r for r in native_rows
                            if r.get('kind') == 'SOURCE_INTERVAL'
                            and r.get('telemetry_source') == slot.source
                            and r.get('view') == slot.view.value and r.get('tenant_id') == slot.tenant
                            and parse_utc(r['at']) < slot.end]
                        prior = [r for r in source_health if parse_utc(r['at']) <= slot.start
                                 and r.get('transition') in {'ACTIVATED', 'DEACTIVATED'}]
                        require((not prior or prior[-1]['transition'] == 'ACTIVATED')
                                and not any(r.get('transition') in {
                                    'DEACTIVATED', 'COLLECTION_FAILED', 'PERSISTENCE_FAILED',
                                    'OVERLAP_PREVENTED', 'CLOCK_REJECTED'}
                                    and slot.start <= parse_utc(r['at']) < slot.end
                                    for r in source_health), 'CUT_NATIVE_HEALTH_CONTRADICTION')
                    if role == 'COLLECTOR' and cut['state'] == 'ACTIVE':
                        require(all(parse_utc(r['at']) >= slot.end for r in native_rows
                                    if r.get('phase') == 'REVOKED'), 'CUT_COLLECTOR_REVOKED')
                    # The unchanged validator already validated these exact rows.
                    # The segment reader must recover ALL of them, in order.
                    allowed = {canonical_sha256(r) for r in native_rows}
                    if version == NATIVE_VERSION:
                        ref = segment_input.native_export
                        require(ref is not None, 'CUT_NATIVE_EXPORT_REQUIRED')
                        assert ref is not None
                        require(ref.spec.segment_binding() == segment_input.binding
                                and ref.root / 'segments' == segment_input.root
                                and ref.limits == segment_input.limits
                                and ref.sha256 == cut['native_export_sha256']
                                == observation['native_export_sha256'], 'CUT_NATIVE_EXPORT_BINDING')
                        exported = verify_native_export(ref.root, ref.name, ref.sha256,
                                                        ref.spec, ref.limits)
                        require(exported.exported_at <= created,
                                'CUT_NATIVE_EXPORT_NOT_YET_AVAILABLE')
                        projected_rows, projection_sha = legacy_projection_rows(exported)
                        require(projection_sha == cut['projection_sha256']
                                == observation['projection_sha256']
                                and projected_rows == native_rows, 'CUT_NATIVE_PROJECTION_BINDING')
                        segment = exported.summary
                        require(segment.head == cut['journal_head'], 'CUT_NATIVE_EXPORT_HEAD')
                    else:
                        require(segment_input.native_export is None, 'CUT_NATIVE_EXPORT_VERSION')
                        segment = verify_segments(
                            segment_input.root, segment_input.binding, segment_input.limits,
                            cut["journal_head"],
                            native_validator=partial(_allowed_native, allowed))
                    require(segment.sealed_at <= created
                            and (version == NATIVE_VERSION or segment.canonical_record_hashes
                                 == tuple(canonical_sha256(r) for r in native_rows)),
                            "CUT_SEGMENT_NATIVE_BINDING")
                else:
                    require(cut["journal_head"] is None, "CUT_BROKER_HEAD")
                    if version == NATIVE_VERSION:
                        require(all(cut[k] is None and observation[k] is None for k in extra),
                                'CUT_BROKER_NATIVE_EXPORT')
            self._native_links(slot, all(c['state'] == 'ACTIVE'
                                         for c in (producer, collector, broker)))
            failure_times = tuple(sorted({parse_utc(t) for c in (producer, collector, broker)
                                          for t in c["failure_times"]}))
            output.append(VerifiedIntervalEvidence(
                slot.binding(), inventory, canonical_sha256([sha(x) for x in record]), known,
                slot.identities(), producer["state"] == "ACTIVE",
                producer["state"] == "ACTIVE", collector["state"] == "ACTIVE"
                and broker["state"] == "ACTIVE", failure_times,
            ))
        return tuple(output)

    def _native_links(self, slot: ReductionSlot, complete: bool) -> None:
        producer, collector, _, _ = self.native
        produced = {(r["telemetry_source"], r["event_id"]): r for r in producer["events"]
                    if r["telemetry_source"] == slot.source
                    and slot.start <= parse_utc(r["event_time"]) < slot.end}
        canonical = {(r["telemetry_source"], r["event_id"]): r for r in collector["canonical"]
                     if r["telemetry_source"] == slot.source
                     and slot.start <= parse_utc(r["event_time"]) < slot.end
                     and parse_utc(r["ingest_time"]) <= slot.cutoff}
        require(set(canonical) <= set(produced)
                and (not complete or set(produced) == set(canonical))
                and set(canonical) == {(s, i) for s, i, _ in slot.identities()},
                "CUT_PRODUCER_COLLECTOR_EVENT_SET")
        for key, row in canonical.items():
            original = produced[key]
            dispositions = [d for d in collector["dispositions"]
                            if (d["topic"], d["partition"], d["offset"])
                            == (row["topic"], row["partition"], row["offset"])]
            require(original["event_time"] == row["event_time"] and len(dispositions) == 1
                    and dispositions[0]["received_bytes_sha256"]
                    == original["outbox_payload_sha256"], "CUT_WIRE_OFFSET_BINDING")


def attach_cut_verifier(provider: ExistingJournalCoverage, policy: CustodyPolicy,
                        expected_policy_sha256: str,
                        records: tuple[tuple[bytes, bytes, bytes, bytes], ...],
                        segments: dict[str, SegmentInput]) -> IndependentCutVerifier:
    """Minimal explicit connection; does not mark local P1/P2 as authenticated."""
    require(provider.times is not None, "JOURNAL_DECISION_TIME_REQUIRED")
    verifier = IndependentCutVerifier(provider, policy, expected_policy_sha256, records, segments)
    provider.interval_verifier = verifier
    provider.report["interval_findings"] = {}
    provider.report["interval_verification"] = "OFFLINE_CUT_CUSTODY_VERIFIER"
    provider.report["custody_policy_sha256"] = expected_policy_sha256
    return verifier
