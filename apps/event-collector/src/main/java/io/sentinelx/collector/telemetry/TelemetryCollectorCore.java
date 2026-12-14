package io.sentinelx.collector.telemetry;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/** Transport-neutral durable ingestion boundary for privacy-safe source observations. */
public final class TelemetryCollectorCore {
    private final ObjectMapper mapper;
    private final TelemetryCanonicalizer canonicalizer;
    private final DurableCollectionStore store;
    private final CollectionRunSpec spec;
    private final Clock clock;
    private io.sentinelx.research.localasof.LocalEvidenceJournal local;
    private PerPollB2 localReceipts;

    synchronized void observeLocal(io.sentinelx.research.localasof.LocalEvidenceJournal observer,PerPollB2 receipts) {
        observeLocal(observer);localReceipts=java.util.Objects.requireNonNull(receipts);
    }

    private Instant receivedAt(byte[] value,TransportMetadata transport) {
        return localReceipts==null?clock.instant().truncatedTo(ChronoUnit.MICROS):localReceipts.receivedAt(transport,value);
    }

    public synchronized void observeLocal(io.sentinelx.research.localasof.LocalEvidenceJournal observer) {
        if(local!=null||!observer.binding().role().equals("COLLECTOR")
                ||!observer.binding().runId().equals(spec.runId().toString()))throw new IllegalArgumentException("LOCAL_CORE_BINDING");
        for(var e:spec.pseudonymEpochs().entrySet())if(!observer.binding().epochs().get(e.getKey().toUpperCase(java.util.Locale.ROOT))
                .equals(e.getValue().keyVersion()+":"+e.getValue().keyEpoch()))throw new IllegalArgumentException("LOCAL_CORE_EPOCH");
        local=observer;
    }

    public TelemetryCollectorCore(ObjectMapper mapper, Clock clock, CollectionRunSpec spec,
            DurableCollectionStore store) {
        this.mapper = mapper;
        this.clock = clock;
        this.spec = spec;
        this.store = store;
        this.canonicalizer = new TelemetryCanonicalizer(mapper, clock);
    }

    public IngestResult ingest(byte[] sourceObservation, TransportMetadata transport) {
        Instant receivedAt = receivedAt(sourceObservation,transport);
        CanonicalTelemetryEvent event;
        try {
            event = canonicalizer.canonicalizeAt(
                    sourceObservation, spec.runId(), transport, receivedAt);
        } catch (TelemetryValidationException exception) {
            SafeIdentity identity = safeIdentity(sourceObservation);
            return store.quarantine(exception.code(), exception.path(), identity.source(), identity.eventId(),
                    receivedAt, transport, sourceObservation);
        } catch (RuntimeException exception) {
            SafeIdentity identity = safeIdentity(sourceObservation);
            return store.quarantine("CANONICALIZATION_FAILURE", "$", identity.source(), identity.eventId(),
                    receivedAt, transport, sourceObservation);
        }
        IngestResult result=store.accept(event);
        if(local!=null) {
            Instant durableAt=clock.instant(); // Actual observed store-return boundary, not ingest_time.
            if(result.status()==IngestResult.Status.ACCEPTED||result.status()==IngestResult.Status.DUPLICATE) {
                try {
                    // Read the actual durable first-ingest canonical file, never the replay arrival.
                    var proof=store.deliveryProof(result);
                    byte[] original=java.nio.file.Files.readAllBytes(result.evidencePath());
                    if(!CanonicalJson.sha256(original).equals(proof.get("file_sha256")))throw new IllegalStateException("LOCAL_STORE_CHANGED");
                    local.stored(original,java.util.Map.of("topic",transport.topic(),"partition",transport.partition(),"offset",transport.offset()),durableAt);
                }catch(java.io.IOException error){local.fail();throw new CollectionIntegrityException("LOCAL_STORE_READBACK",error);}
            }else local.transition(event.telemetrySource().name(),"FAILED",event.eventId().toString(),event.eventTime());
        }
        return result;
    }

    /** Records transport-boundary rejection without persisting the raw payload. */
    public IngestResult rejectTransport(byte[] sourceObservation, TransportMetadata transport, String code) {
        Instant receivedAt = receivedAt(sourceObservation,transport);
        SafeIdentity identity = safeIdentity(sourceObservation);
        return store.quarantine(code, "$transport", identity.source(), identity.eventId(),
                receivedAt, transport, sourceObservation);
    }

    /** Isolates a trusted foreign-run transport record without rejecting the active run. */
    public IngestResult isolateForeignTransport(TelemetrySource source, TransportMetadata transport,
            byte[] sourceObservation) {
        Instant receivedAt = receivedAt(sourceObservation,transport);
        return store.isolateForeignTransport(source, null, receivedAt, transport, sourceObservation);
    }

    /** Replay uses the production canonicalizer with an explicitly injected receipt time. */
    public CanonicalTelemetryEvent replay(byte[] sourceObservation, Instant ingestTime) {
        return canonicalizer.replay(sourceObservation, spec.runId(), ingestTime);
    }

    public java.util.Map<String, Object> deliveryProof(IngestResult result) {
        return store.deliveryProof(result);
    }

    private SafeIdentity safeIdentity(byte[] sourceObservation) {
        try {
            JsonNode root = mapper.readTree(sourceObservation);
            if (root == null || !root.isObject()) return SafeIdentity.EMPTY;
            TelemetrySource source = null;
            UUID eventId = null;
            JsonNode sourceNode = root.get("telemetry_source");
            if (sourceNode != null && sourceNode.isTextual()) {
                try { source = TelemetrySource.valueOf(sourceNode.asText()); }
                catch (IllegalArgumentException ignored) { source = null; }
            }
            JsonNode idNode = root.get("event_id");
            if (idNode != null && idNode.isTextual()) {
                try { eventId = UUID.fromString(idNode.asText()); }
                catch (IllegalArgumentException ignored) { eventId = null; }
            }
            return new SafeIdentity(source, eventId);
        } catch (RuntimeException ignored) {
            return SafeIdentity.EMPTY;
        }
    }

    private record SafeIdentity(TelemetrySource source, UUID eventId) {
        private static final SafeIdentity EMPTY = new SafeIdentity(null, null);
    }
}
