package io.sentinelx.nexushr.auth.telemetry.v2.database;
public interface DatabaseTelemetryOutboxTransport{void publish(DatabaseTelemetryOutboxRepository.Pending event);}
