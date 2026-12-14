package io.sentinelx.nexushr.auth.telemetry.v2.resource;

interface SystemResourceTelemetryOutboxTransport {
    void publish(SystemResourceTelemetryOutboxRepository.Pending event);
}
