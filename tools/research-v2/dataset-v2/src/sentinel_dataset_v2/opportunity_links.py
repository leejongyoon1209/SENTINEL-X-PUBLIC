"""Check observed event links across already verified native inputs and sealed export."""

from base64 import b64decode
from collections import Counter

from .canonical import canonical_sha256, parse_utc
from .constants import PRIMARY_TELEMETRY_SOURCES
from .local_native_emission import NativeEmission
from .opportunity_observer import read_verified_prefix
from .sealed import SealedIntake, TOPICS, digest, object_json, require


def audit_links(stream, key, head, producer: NativeEmission, broker_offsets: dict,
                collector: NativeEmission, export: SealedIntake) -> dict:
    """Audit provenance only. Broker offset and export inputs must have independent pins.

    broker_offsets maps (topic, partition, offset) to the wire digest returned
    by the pinned independently read broker range. It is not a watermark proof.
    """
    run = export.bindings.collection_run_id
    rows = read_verified_prefix(stream, key, run, head)
    sources = {s: Counter() for s in PRIMARY_TELEMETRY_SOURCES}
    originals = {}
    seen_opportunities = set()
    producer_roles = set()
    for frame in producer.frames:
        require(frame['binding']['runId'] == run and frame['binding']['role'] == 'PRODUCER',
                'OPPORTUNITY_PRODUCER_SCOPE')
        producer_roles.add(frame['binding']['writer'])
        if frame['kind'] == 'MATERIAL':
            raw = b64decode(frame['data']['original_base64'], validate=True)
            doc = object_json(raw)
            identity = (doc['telemetry_source'], doc['event_id'])
            require(identity[0] == frame['source'] and originals.get(identity, raw) == raw,
                    'OPPORTUNITY_PRODUCER_CONFLICT')
            originals[identity] = raw
    require(len(producer_roles) == 1, 'OPPORTUNITY_PRODUCER_WRITER')
    delivered = {}
    saved = {}
    collector_roles = set()
    for frame in collector.frames:
        require(frame['binding']['runId'] == run and frame['binding']['role'] == 'COLLECTOR',
                'OPPORTUNITY_COLLECTOR_SCOPE')
        collector_roles.add(frame['binding']['writer'])
        if frame['kind'] == 'NATIVE' and frame['native'].get('phase') == 'STORE_DURABLE':
            native = frame['native']
            identity = (native['telemetry_source'], native['event_id'])
            if identity[0] is not None and identity[1] is not None:
                require(native['header_run_id'] == run and identity not in delivered, 'OPPORTUNITY_COLLECTOR_DUPLICATE')
                delivered[identity] = native
        if frame['kind'] == 'STORED':
            raw = b64decode(frame['data']['canonical_base64'], validate=True)
            canonical = object_json(raw)
            identity = (canonical['telemetry_source'], canonical['event_id'])
            require(canonical['collection_run_id'] == run and saved.get(identity, raw) == raw,
                    'OPPORTUNITY_CANONICAL_CONFLICT')
            require(parse_utc(canonical['ingest_time']) <= parse_utc(frame['data']['durable_at'])
                    <= parse_utc(frame['known_at']), 'OPPORTUNITY_COLLECTOR_TIME_ORDER')
            saved[identity] = raw
    require(len(collector_roles) == 1 and collector_roles.isdisjoint(producer_roles), 'OPPORTUNITY_COLLECTOR_WRITER')
    events = {(e.telemetry_source,e.event_id): e for e in (*export.events,*export.service_events)}
    for row in rows:
        source = row['source']
        stats = sources[source]
        stats[row['phase'].lower()] += 1
        if row['event'] is None:
            continue
        identity = (source, row['event'])
        seen_opportunities.add(identity)
        if identity not in originals or identity not in delivered or identity not in saved or identity not in events:
            stats['unlinked'] += 1
            continue
        raw, delivery, stored, final = originals[identity], delivered[identity], saved[identity], events[identity]
        position = (delivery['topic'], delivery['partition'], delivery['offset'])
        require(position[0] == TOPICS[source], 'OPPORTUNITY_BROKER_TOPIC')
        if position not in broker_offsets:
            stats['unlinked'] += 1
            continue
        wire = digest(raw)
        require(row['wire_sha256'] in (None, wire) and delivery['received_bytes_sha256'] == wire == broker_offsets[position],
                'OPPORTUNITY_WIRE_CONFLICT')
        source_doc = object_json(raw)
        payload_pin = canonical_sha256(source_doc)
        stored_doc = object_json(stored)
        require(stored_doc['source_payload_sha256'] == payload_pin == final.source_payload_sha256
                and parse_utc(source_doc['event_time']) == parse_utc(stored_doc['event_time']) == final.event_time
                and parse_utc(stored_doc['ingest_time']) == final.ingest_time
                and delivery['data']['file_sha256'] == digest(stored), 'OPPORTUNITY_EXPORT_CONFLICT')
        stats['linked'] += 1
    for source, _ in set(events) - seen_opportunities:
        sources[source]['sealed_without_opportunity'] += 1
    for stats in sources.values():
        stats['open_without_terminal'] = stats['open'] - sum(stats[k] for k in ('bound','failed','missed','interrupted','partial'))
    return {'sources': {source: dict(stats) for source, stats in sources.items()},
            'cutoff_completeness': 'UNKNOWN', 'official_eligible': False}
