package io.sentinelx.collector.telemetry;

import java.time.Instant;
import java.util.UUID;
import tools.jackson.databind.node.ObjectNode;

public record SourceObservation(
        SourceSchema schema,
        UUID eventId,
        Instant eventTime,
        CapturePoint capturePoint,
        Availability availability,
        ObjectNode correlation,
        ObjectNode pseudonymContexts,
        ObjectNode payload,
        ObjectNode sourceDocument,
        String sourcePayloadSha256) {}
