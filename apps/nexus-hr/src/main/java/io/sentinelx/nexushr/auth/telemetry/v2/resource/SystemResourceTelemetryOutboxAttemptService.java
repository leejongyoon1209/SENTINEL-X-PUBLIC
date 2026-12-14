package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import java.time.Clock;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class SystemResourceTelemetryOutboxAttemptService {
    private final SystemResourceTelemetryOutboxRepository repository;
    private final SystemResourceTelemetryOutboxTransport transport;
    private final SystemResourceTelemetryProperties properties;
    private final Clock clock;
    private final io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence;
    public SystemResourceTelemetryOutboxAttemptService(SystemResourceTelemetryOutboxRepository repository,
            SystemResourceTelemetryOutboxTransport transport, SystemResourceTelemetryProperties properties,
            Clock clock) { this(repository,transport,properties,clock,new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence()); }
    @org.springframework.beans.factory.annotation.Autowired
    public SystemResourceTelemetryOutboxAttemptService(SystemResourceTelemetryOutboxRepository repository,
            SystemResourceTelemetryOutboxTransport transport,SystemResourceTelemetryProperties properties,Clock clock,
            io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence) {
        this.repository=repository;this.transport=transport;this.properties=properties;this.clock=clock;this.evidence=evidence;
    }
    @Transactional public void publish(UUID id) {
        repository.lock(id).ifPresent(event -> {
            try(var publication=evidence.beginSourcePublication(event.runId(),"SYSTEM_RESOURCE",event.eventId())) {
            var at = clock.instant();
            try { transport.publish(event); publication.returned(); }
            catch (RuntimeException exception) {
                int attempt = event.attemptCount() + 1;
                repository.failed(id, at, at.plus(properties.retryDelay()), attempt >= properties.maxAttempts());
                return;
            }
            repository.published(id, at);
            }
        });
    }
}
