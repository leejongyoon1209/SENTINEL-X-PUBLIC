package io.sentinelx.nexushr.auth.telemetry.v2.http;

import java.time.Instant;

record HttpTelemetryObservation(String method, String routeTemplate, long requestBytes,
        boolean requestMeasurementComplete, int statusCode, long responseBytes,
        boolean responseMeasurementComplete, long latencyMicros, String completionState,
        String errorCategory, Instant completedAt, F2QueryStructure.Result parameterStructure) {
    HttpTelemetryObservation(String method, String routeTemplate, long requestBytes,
            boolean requestMeasurementComplete, int statusCode, long responseBytes,
            boolean responseMeasurementComplete, long latencyMicros, String completionState,
            String errorCategory, Instant completedAt) {
        this(method, routeTemplate, requestBytes, requestMeasurementComplete, statusCode,
                responseBytes, responseMeasurementComplete, latencyMicros, completionState,
                errorCategory, completedAt, null);
    }
}
