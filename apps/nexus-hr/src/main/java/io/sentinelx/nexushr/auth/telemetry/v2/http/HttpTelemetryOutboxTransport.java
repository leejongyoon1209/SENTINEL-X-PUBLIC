package io.sentinelx.nexushr.auth.telemetry.v2.http;

interface HttpTelemetryOutboxTransport {
    void publish(HttpTelemetryOutboxRepository.Pending event);
}
