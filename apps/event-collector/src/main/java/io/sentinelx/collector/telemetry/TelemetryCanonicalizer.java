package io.sentinelx.collector.telemetry;

import java.time.Clock;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

public final class TelemetryCanonicalizer {
    public static final String CANONICAL_SCHEMA_NAME = "sentinel.telemetry.canonical-event";
    public static final String CANONICAL_SCHEMA_VERSION = "2.0.0";
    public static final String COLLECTOR_VERSION = "telemetry-collector-v2.0.0";
    private static final DateTimeFormatter UTC = new DateTimeFormatterBuilder().appendInstant(6).toFormatter();

    private final ObjectMapper mapper;
    private final SourceObservationValidator validator;
    private final Clock clock;

    public TelemetryCanonicalizer(ObjectMapper mapper, Clock clock) {
        this.mapper = mapper;
        this.validator = new SourceObservationValidator(mapper);
        this.clock = clock;
    }

    public CanonicalTelemetryEvent canonicalize(byte[] sourceBytes, UUID runId, TransportMetadata transport) {
        return canonicalizeAt(sourceBytes, runId, transport, clock.instant());
    }

    public CanonicalTelemetryEvent replay(byte[] sourceBytes, UUID runId, Instant injectedIngestTime) {
        return canonicalizeAt(sourceBytes, runId, TransportMetadata.replay(), injectedIngestTime);
    }

    public CanonicalTelemetryEvent canonicalizeAt(
            byte[] sourceBytes, UUID runId, TransportMetadata transport, Instant ingestTime) {
        SourceObservation observation = validator.parse(sourceBytes);
        if (transport.topic() != null && !transport.topic().equals(observation.schema().topic())) {
            throw new TelemetryValidationException("SOURCE_TOPIC_MISMATCH", "$.provenance.topic");
        }
        Instant receipt = ingestTime.truncatedTo(ChronoUnit.MICROS);
        ObjectNode envelope = mapper.createObjectNode();
        envelope.put("canonical_schema_name", CANONICAL_SCHEMA_NAME);
        envelope.put("canonical_schema_version", CANONICAL_SCHEMA_VERSION);
        envelope.put("collection_run_id", runId.toString());
        envelope.put("source_schema_name", observation.schema().schemaName());
        envelope.put("source_schema_version", SourceSchema.VERSION);
        envelope.put("telemetry_source", observation.schema().source().name());
        envelope.put("event_id", observation.eventId().toString());
        envelope.put("event_time", UTC.format(observation.eventTime()));
        envelope.put("ingest_time", UTC.format(receipt));
        envelope.put("capture_point", observation.capturePoint().name());
        envelope.put("availability", observation.availability().name());
        envelope.set("correlation", observation.correlation().deepCopy());
        envelope.set("pseudonym_contexts", observation.pseudonymContexts().deepCopy());
        envelope.set("source_payload", observation.payload().deepCopy());
        envelope.put("source_payload_sha256", observation.sourcePayloadSha256());
        ObjectNode provenance = mapper.createObjectNode();
        if (transport.topic() == null) provenance.putNull("topic"); else provenance.put("topic", transport.topic());
        if (transport.partition() == null) provenance.putNull("partition"); else provenance.put("partition", transport.partition());
        if (transport.offset() == null) provenance.putNull("offset"); else provenance.put("offset", transport.offset());
        provenance.put("collector_version", COLLECTOR_VERSION);
        envelope.set("provenance", provenance);
        byte[] canonicalBytes = CanonicalJson.bytes(envelope);
        return new CanonicalEnvelopeValidator(mapper).parse(canonicalBytes);
    }
}
