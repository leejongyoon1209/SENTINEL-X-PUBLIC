package io.sentinelx.nexushr.auth.telemetry.v2.publication;

public record AuthTelemetryObservation(
        String eventType, String result, String failureCategory, String authMethod, String role) {
    public static AuthTelemetryObservation attempt() {
        return new AuthTelemetryObservation("AUTHENTICATION_ATTEMPT", null, null, "PASSWORD", null);
    }
    public static AuthTelemetryObservation failure(String category) {
        return new AuthTelemetryObservation("AUTHENTICATION_FAILURE", "FAILURE", category, "PASSWORD", null);
    }
    public static AuthTelemetryObservation success(String eventType, String method, String role) {
        return new AuthTelemetryObservation(eventType, "SUCCESS", null, method, role);
    }
}
