package io.sentinelx.nexushr.auth.telemetry.v2.database;

import java.time.Instant;
import java.util.UUID;

record DatabaseTelemetryObservation(UUID eventId,UUID operationId,SqlNormalizer.Result normalized,String outcome,
        String errorCategory,long latencyMicros,Long rowsAffected,Long rowsReturned,Instant eventTime){}
