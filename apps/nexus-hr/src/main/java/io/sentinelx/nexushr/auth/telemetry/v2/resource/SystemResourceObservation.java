package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import java.time.Instant;
import java.util.UUID;

record SystemResourceObservation(UUID eventId, Instant sampleStart, Instant sampleEnd,
                                 String availability, ResourceMeasurement measurement) {}
