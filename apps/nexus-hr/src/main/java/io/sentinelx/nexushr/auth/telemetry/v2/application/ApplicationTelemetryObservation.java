package io.sentinelx.nexushr.auth.telemetry.v2.application;

import java.time.Instant;
import java.util.UUID;

record ApplicationTelemetryObservation(UUID operationId,String action,String resourceClass,
        String authorizationOutcome,String businessOutcome,Integer recordCount,String errorCategory,Instant completedAt){}
