package io.sentinelx.collector.telemetry;

import java.time.Instant;
import java.util.UUID;
import tools.jackson.databind.node.ObjectNode;

public record CanonicalTelemetryEvent(
        UUID collectionRunId,
        TelemetrySource telemetrySource,
        UUID eventId,
        Instant eventTime,
        Instant ingestTime,
        String sourcePayloadSha256,
        ObjectNode document,
        byte[] canonicalBytes,
        String canonicalRecordSha256) {

    public CanonicalTelemetryEvent {
        canonicalBytes = canonicalBytes.clone();
    }

    @Override
    public byte[] canonicalBytes() {
        return canonicalBytes.clone();
    }
}
