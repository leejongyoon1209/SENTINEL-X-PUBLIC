package io.sentinelx.nexushr.auth.telemetry.v2.application;

interface ApplicationTelemetryOutboxTransport {void publish(ApplicationTelemetryOutboxRepository.Pending event);}
