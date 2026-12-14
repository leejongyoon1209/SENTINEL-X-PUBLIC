package io.sentinelx.nexushr.auth.telemetry.v2.publication;

public interface AuthTelemetryOutboxTransport {
    void publish(AuthTelemetryOutboxRepository.Pending event);
}
