"""Independent local Source observer for an isolated run. No eligibility authority."""

from argparse import ArgumentParser
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from selectors import DefaultSelector, EVENT_READ
import socket
import stat
import struct
from time import monotonic_ns, time_ns
from typing import BinaryIO
from uuid import UUID

from .canonical import canonical_bytes, parse_utc
from .constants import PRIMARY_TELEMETRY_SOURCES
from .time_contract import OpportunityTimes


VERSION = 'sx-source-opportunity-v1'
TERMINAL = frozenset({'BOUND', 'FAILED', 'MISSED', 'INTERRUPTED', 'PARTIAL'})
MAX_FRAME = 512
MAX_OPPORTUNITIES_PER_SOURCE = 8192
SNAPSHOT_REQUEST = b'SX-OPPORTUNITY-SNAPSHOT-1\n'
MAX_SNAPSHOT = 4096


def _check(condition, code):
    if not condition:
        raise ValueError(code)


def _uuid(value):
    _check(str(UUID(value)) == value, 'OPPORTUNITY_UUID')
    return value


@dataclass(frozen=True)
class Frame:
    run: str
    source: str
    opportunity: str
    phase: str
    source_at: str
    event: str | None
    wire_sha256: str | None

    @classmethod
    def parse(cls, raw: bytes):
        _check(0 < len(raw) <= MAX_FRAME and raw.endswith(b'\n') and raw.count(b'\n') == 1, 'OPPORTUNITY_FRAME')
        run, source, opportunity, phase, at, event, wire = raw[:-1].decode('ascii').split('\t')
        _check(source in PRIMARY_TELEMETRY_SOURCES and phase in TERMINAL | {'OPEN'}, 'OPPORTUNITY_PHASE')
        parse_utc(at)
        if phase == 'BOUND':
            _uuid(event)
            _check(wire == '-' or re.fullmatch('[0-9a-f]{64}', wire) is not None, 'OPPORTUNITY_WIRE')
        elif phase == 'PARTIAL' and source == 'SYSTEM_RESOURCE' and event != '-':
            _uuid(event)
            _check(wire == '-', 'OPPORTUNITY_PARTIAL_RESOURCE_WIRE')
        else:
            _check(event == wire == '-', 'OPPORTUNITY_NON_EVENT_PAYLOAD')
        return cls(_uuid(run), source, _uuid(opportunity), phase, at,
                   None if event == '-' else event, None if wire == '-' else wire)


class WitnessJournal:
    """One authorized peer, fresh file, separately held Ed25519 key and per-source sequence."""

    def __init__(self, stream: BinaryIO, key, run: str, start: datetime, end: datetime):
        _check(start < end, 'OPPORTUNITY_WINDOW')
        self.stream, self.key, self.run = stream, key, _uuid(run)
        self.start, self.end = start, end
        self.next_sequence = dict.fromkeys(PRIMARY_TELEMETRY_SOURCES, 1)
        self.known: dict[tuple[str, str], tuple[int, str]] = {}
        self.events: set[tuple[str, str]] = set()
        self.failed = False
        self.head = '0'*64

    def append(self, frame: Frame):
        _check(not self.failed and frame.run == self.run, 'OPPORTUNITY_RUN_OR_JOURNAL')
        identity = (frame.source, frame.opportunity)
        from_source = parse_utc(frame.source_at)
        if frame.phase == 'OPEN':
            _check(identity not in self.known and self.start <= from_source < self.end, 'OPPORTUNITY_DUPLICATE_OR_WINDOW')
            sequence = self.next_sequence[frame.source]
            _check(sequence <= MAX_OPPORTUNITIES_PER_SOURCE, 'OPPORTUNITY_SEQUENCE_LIMIT')
        else:
            _check(identity in self.known and self.known[identity][1] == 'OPEN', 'OPPORTUNITY_MISSING_OPEN')
            sequence = self.known[identity][0]
        event_key = (frame.source, frame.event)
        _check(frame.event is None or event_key not in self.events, 'OPPORTUNITY_DUPLICATE_EVENT')
        row = {'version': VERSION, 'run': self.run, 'source': frame.source, 'opportunity': frame.opportunity,
               'sequence': sequence, 'phase': frame.phase, 'source_at': frame.source_at, 'event': frame.event,
               'wire_sha256': frame.wire_sha256, 'previous_receipt_sha256': self.head,
               'observed_utc_ns': str(time_ns()), 'observed_monotonic_ns': str(monotonic_ns())}
        try:
            native = canonical_bytes(row)
            self._force(native + b'\n')
            receipt = {'row_sha256': sha256(native).hexdigest(), 'observer_forced_utc_ns': str(time_ns()),
                       'observer_forced_monotonic_ns': str(monotonic_ns()),
                       'time_trust': 'CLOCK_UNVERIFIED'}
            payload = canonical_bytes(receipt)
            signed = canonical_bytes({'receipt': receipt, 'signature_hex': self.key.sign(payload).hex()})
            self._force(signed + b'\n')
            self.head = sha256(signed).hexdigest()
        except (OSError, ValueError, RuntimeError):
            self.failed = True
            raise
        self.known[identity] = (sequence, frame.phase)
        if frame.phase == 'OPEN':
            self.next_sequence[frame.source] += 1
        if frame.event is not None:
            self.events.add(event_key)

    def _force(self, data: bytes):
        if self.stream.write(data) != len(data):
            raise OSError('OPPORTUNITY_WRITE_TRUNCATED')
        self.stream.flush()
        os.fsync(self.stream.fileno())

    def snapshot(self) -> dict:
        return {'next_sequence': self.next_sequence.copy(), 'head_sha256': self.head, 'failed': self.failed,
                'unresolved': sum(phase == 'OPEN' for _, phase in self.known.values()),
                'time_trust': 'CLOCK_UNVERIFIED', 'cutoff_completeness': 'UNKNOWN'}

    def signed_snapshot(self) -> bytes:
        _check(not self.failed, 'OPPORTUNITY_JOURNAL_FAILED')
        snapshot = {'version': VERSION, 'run': self.run, 'observer_uid': os.geteuid(),
                    'observed_monotonic_ns': str(monotonic_ns()), **self.snapshot()}
        return canonical_bytes({'snapshot': snapshot,
                                'signature_hex': self.key.sign(canonical_bytes(snapshot)).hex()})


def verify_snapshot(raw: bytes, key, run: str, observer_uid: int) -> dict:
    _check(0 < len(raw) <= MAX_SNAPSHOT, 'OPPORTUNITY_SNAPSHOT_SIZE')
    envelope = json.loads(raw)
    _check(canonical_bytes(envelope) == raw and set(envelope) == {'snapshot', 'signature_hex'},
           'OPPORTUNITY_SNAPSHOT_FORMAT')
    snapshot = envelope['snapshot']
    key.verify(bytes.fromhex(envelope['signature_hex']), canonical_bytes(snapshot))
    _check(set(snapshot) == {'version', 'run', 'observer_uid', 'observed_monotonic_ns',
                               'next_sequence', 'head_sha256', 'failed', 'unresolved',
                               'time_trust', 'cutoff_completeness'}, 'OPPORTUNITY_SNAPSHOT_FORMAT')
    counts = snapshot['next_sequence']
    _check(snapshot['version'] == VERSION and snapshot['run'] == _uuid(run)
           and type(observer_uid) is int and observer_uid > 0 and snapshot['observer_uid'] == observer_uid
           and snapshot['failed'] is False and snapshot['cutoff_completeness'] == 'UNKNOWN'
           and snapshot['time_trust'] == 'CLOCK_UNVERIFIED'
           and re.fullmatch(r'[0-9]+', snapshot['observed_monotonic_ns']) is not None
           and re.fullmatch(r'[0-9a-f]{64}', snapshot['head_sha256']) is not None
           and counts.keys() == set(PRIMARY_TELEMETRY_SOURCES)
           and all(type(n) is int and 1 <= n <= MAX_OPPORTUNITIES_PER_SOURCE + 1 for n in counts.values())
           and type(snapshot['unresolved']) is int
           and 0 <= snapshot['unresolved'] <= sum(n - 1 for n in counts.values())
           and (snapshot['head_sha256'] == '0'*64) == all(n == 1 for n in counts.values()),
           'OPPORTUNITY_SNAPSHOT_BINDING')
    return snapshot


def read_verified_prefix(stream: BinaryIO, public_key, run: str, expected_head: str, *,
                         final_head: str | None = None, permit_live_tail: bool = False) -> list[dict]:
    """Return the prefix at an independent pin and optionally verify all later appends."""
    records = _read_timed_prefix(stream, public_key, run, expected_head, final_head=final_head,
                                 permit_live_tail=permit_live_tail)
    return [row for row, _ in records]


def _read_timed_prefix(stream: BinaryIO, public_key, run: str, expected_head: str, *,
                       final_head: str | None = None, permit_live_tail: bool = False) -> list[tuple[dict, int]]:
    _uuid(run)
    rows = []
    head = '0'*64
    prefix_length = 0 if expected_head == head else None
    open_rows = {}
    next_sequence = dict.fromkeys(PRIMARY_TELEMETRY_SOURCES, 1)
    seen_events = set()
    prior_clock = -1
    _check(not permit_live_tail or final_head is not None, 'OPPORTUNITY_LIVE_TAIL_REQUIRES_PIN')
    for _ in range(2 * len(PRIMARY_TELEMETRY_SOURCES) * MAX_OPPORTUNITIES_PER_SOURCE + 1):
        if permit_live_tail and head == final_head:
            break
        native = stream.readline(4097)
        if not native:
            break
        signed = stream.readline(4097)
        _check(all(0 < len(line) <= 4096 and line.endswith(b'\n') for line in (native, signed)),
               'OPPORTUNITY_LEDGER_TRUNCATED')
        row, envelope = json.loads(native), json.loads(signed)
        _check(canonical_bytes(row) + b'\n' == native and canonical_bytes(envelope) + b'\n' == signed,
               'OPPORTUNITY_LEDGER_CANONICAL')
        receipt = envelope['receipt']
        public_key.verify(bytes.fromhex(envelope['signature_hex']), canonical_bytes(receipt))
        _check(row['run'] == run and row['version'] == VERSION and row['previous_receipt_sha256'] == head
               and receipt['row_sha256'] == sha256(native[:-1]).hexdigest()
               and receipt['time_trust'] == 'CLOCK_UNVERIFIED', 'OPPORTUNITY_LEDGER_LINK')
        seen, forced = int(row['observed_monotonic_ns']), int(receipt['observer_forced_monotonic_ns'])
        _check(prior_clock <= seen <= forced, 'OPPORTUNITY_LEDGER_MONOTONIC')
        prior_clock = forced
        phase, source, identity = row['phase'], row['source'], row['opportunity']
        frame = Frame.parse(('\t'.join((run, source, identity, phase, row['source_at'],
                                      row['event'] or '-', row['wire_sha256'] or '-')) + '\n').encode('ascii'))
        index = (source, identity)
        seq = row['sequence']
        _check(type(seq) is int and 1 <= seq <= MAX_OPPORTUNITIES_PER_SOURCE, 'OPPORTUNITY_LEDGER_SEQUENCE')
        if phase == 'OPEN':
            _check(index not in open_rows and seq == next_sequence[source], 'OPPORTUNITY_LEDGER_SEQUENCE')
            open_rows[index] = (seq, True)
            next_sequence[source] += 1
        else:
            _check(open_rows.get(index) == (seq, True), 'OPPORTUNITY_LEDGER_TERMINAL')
            open_rows[index] = (seq, False)
        if frame.event is not None:
            _check((source, frame.event) not in seen_events, 'OPPORTUNITY_LEDGER_EVENT')
            seen_events.add((source, frame.event))
        rows.append((row, forced))
        head = sha256(signed[:-1]).hexdigest()
        if head == expected_head:
            prefix_length = len(rows)
    else:
        raise ValueError('OPPORTUNITY_LEDGER_LIMIT')
    _check(head == (expected_head if final_head is None else final_head) and prefix_length is not None,
           'OPPORTUNITY_LEDGER_HEAD')
    return rows[:prefix_length]


def audit_precommitted_times(
    stream: BinaryIO, public_key, run: str, expected_head: str, *,
    final_head: str, decision: datetime, view: str, precommit_durable_upper: datetime,
    authenticated_clock_bounds,
) -> dict:
    """Audit an independently committed prefix using a verified same-boot UTC mapping.

    The caller verifies the clock, precommit owner, run binding and epoch. The
    original Source timestamps and the unverified observer wall clock establish
    none of those inputs. This audit never infers complete Source coverage.
    """
    times = OpportunityTimes.from_decision_time(decision)
    _check(view in {'CONTEXT', 'TARGET'}, 'OPPORTUNITY_CUT_VIEW')
    cutoff = times.decision_time if view == 'CONTEXT' else times.score_available_time
    _check(precommit_durable_upper.utcoffset() is not None and precommit_durable_upper <= cutoff,
           'OPPORTUNITY_PRECOMMIT_LATE')
    records = _read_timed_prefix(stream, public_key, run, expected_head, final_head=final_head)
    stats = {source: {'durable_by_cutoff': 0, 'unknown': 0} for source in PRIMARY_TELEMETRY_SOURCES}
    for row, force_ns in records:
        group = stats[row['source']]
        try:
            lower, upper = authenticated_clock_bounds(force_ns)
        except (ValueError, TimeoutError):
            group['unknown'] += 1
            continue
        _check(lower.utcoffset() is not None and upper.utcoffset() is not None and lower <= upper,
               'OPPORTUNITY_CLOCK_BOUNDS')
        _check(lower <= precommit_durable_upper, 'OPPORTUNITY_CLOCK_PRECOMMIT_CONFLICT')
        if upper <= precommit_durable_upper:
            group['durable_by_cutoff'] += 1
        else:
            group['unknown'] += 1
    return {'cutoff': cutoff.isoformat(), 'sources': stats,
            'cutoff_completeness': 'UNKNOWN', 'official_eligible': False}


def _protected_dir(path: Path):
    _check(path.is_absolute() and path.resolve(strict=True) == path, 'OPPORTUNITY_DIR_PATH')
    meta = path.stat()
    _check(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.geteuid() and meta.st_mode & 0o027 == 0,
           'OPPORTUNITY_DIR_CUSTODY')


def _read_key(path: Path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        m = os.fstat(f.fileno())
        _check(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_uid == os.geteuid()
               and m.st_mode & 0o077 == 0 and 0 < m.st_size <= 4096, 'OPPORTUNITY_KEY_CUSTODY')
        key = load_pem_private_key(f.read(4097), password=None)
    _check(isinstance(key, Ed25519PrivateKey), 'OPPORTUNITY_KEY_TYPE')
    return key


def _handle(conn, peer_uid, journal, *, snapshot=False):
    with conn:
        conn.settimeout(0.2)
        _, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != peer_uid:
            return
        try:
            with conn.makefile('rb') as source:
                row = source.readline(MAX_FRAME + 1)
                if snapshot:
                    _check(row == SNAPSHOT_REQUEST, 'OPPORTUNITY_SNAPSHOT_REQUEST')
                    conn.sendall(journal.signed_snapshot() + b'\n')
                else:
                    journal.append(Frame.parse(row))
                    conn.sendall(b'K')
        except (OSError, ValueError, RuntimeError):
            try:
                conn.sendall(b'E')
            except OSError:
                pass


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--socket', type=Path, required=True)
    parser.add_argument('--journal', type=Path, required=True)
    parser.add_argument('--key', type=Path, required=True)
    parser.add_argument('--source-uid', type=int, required=True)
    parser.add_argument('--snapshot-socket', type=Path)
    parser.add_argument('--snapshot-uid', type=int)
    parser.add_argument('--journal-read-gid', type=int)
    parser.add_argument('--run', required=True)
    parser.add_argument('--start', required=True, type=parse_utc)
    parser.add_argument('--end', required=True, type=parse_utc)
    args = parser.parse_args()
    _check(hasattr(socket, 'SO_PEERCRED') and 0 < args.source_uid != os.geteuid(), 'OPPORTUNITY_DISTINCT_LINUX_UID')
    _check((args.snapshot_socket is None) == (args.snapshot_uid is None), 'OPPORTUNITY_SNAPSHOT_OPTIONS')
    if args.snapshot_socket is not None:
        _check(args.snapshot_socket != args.socket and args.snapshot_uid > 0
               and args.snapshot_uid not in {args.source_uid, os.geteuid()}, 'OPPORTUNITY_SNAPSHOT_UID')
    if args.journal_read_gid is not None:
        _check(args.snapshot_uid is not None and args.journal_read_gid == args.snapshot_uid
               and args.journal.parent.stat().st_gid == args.journal_read_gid
               and args.journal.parent.stat().st_mode & stat.S_ISGID, 'OPPORTUNITY_JOURNAL_READ_GID')
    paths = (args.socket, args.journal, args.key, args.snapshot_socket)
    for path in (path for path in paths if path is not None):
        _protected_dir(path.parent)
    key = _read_key(args.key)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with (os.fdopen(os.open(args.journal, flags, 0o600), 'wb') as stream,
          socket.socket(socket.AF_UNIX) as listener, socket.socket(socket.AF_UNIX) as snapshot_listener,
          DefaultSelector() as selector):
        if args.journal_read_gid is not None:
            _check(os.fstat(stream.fileno()).st_gid == args.journal_read_gid, 'OPPORTUNITY_JOURNAL_READ_GID')
            os.fchmod(stream.fileno(), 0o640)
        os.fsync(stream.fileno())
        journal = WitnessJournal(stream, key, args.run, args.start, args.end)
        dirfd = os.open(args.journal.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
        listener.bind(str(args.socket))
        args.socket.chmod(0o660)
        listener.listen(24)
        selector.register(listener, EVENT_READ, (args.source_uid, False))
        if args.snapshot_socket is not None:
            snapshot_listener.bind(str(args.snapshot_socket))
            args.snapshot_socket.chmod(0o660)
            snapshot_listener.listen(4)
            selector.register(snapshot_listener, EVENT_READ, (args.snapshot_uid, True))
        try:
            while not journal.failed:
                for ready, _ in selector.select():
                    if journal.failed:
                        break
                    conn, _ = ready.fileobj.accept()
                    uid, is_snapshot = ready.data
                    _handle(conn, uid, journal, snapshot=is_snapshot)
        except KeyboardInterrupt:
            pass
    print(json.dumps(journal.snapshot(), sort_keys=True))
    if journal.failed:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
