package io.sentinelx.nexushr.auth.telemetry.v2.publication;

import java.time.Clock;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthTelemetryOutboxAttemptService {
    private static final Logger log = LoggerFactory.getLogger(AuthTelemetryOutboxAttemptService.class);
    private final AuthTelemetryOutboxRepository repository;
    private final AuthTelemetryOutboxTransport transport;
    private final AuthTelemetryPublicationProperties properties;
    private final Clock clock;
    private final io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence;
    public AuthTelemetryOutboxAttemptService(AuthTelemetryOutboxRepository repository,
            AuthTelemetryOutboxTransport transport, AuthTelemetryPublicationProperties properties, Clock clock) {
        this(repository, transport, properties, clock,
                new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence());
    }
    @org.springframework.beans.factory.annotation.Autowired
    public AuthTelemetryOutboxAttemptService(AuthTelemetryOutboxRepository repository,
            AuthTelemetryOutboxTransport transport, AuthTelemetryPublicationProperties properties, Clock clock,
            io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence) {
        this.repository=repository; this.transport=transport; this.properties=properties; this.clock=clock;
        evidence.requireSeparateNormalRun(properties.collectionRunId());
        this.evidence = evidence;
    }
    @Transactional
    public void publish(UUID eventId) {
        repository.lock(eventId).ifPresent(event -> {
            if (!evidence.allowPublication(event.runId())) return;
            var witness = evidence.publication(event.runId(), "AUTH", eventId);
            if (witness == null && evidence.requiresWitness(event.runId())) return;
            if (witness != null) witness.transaction("SEND_TX");
            var attemptedAt = clock.instant();
            try {
                transport.publish(event);
                if (witness != null) witness.outcome("ACK");
            } catch (RuntimeException exception) {
                if (witness != null) witness.outcome("UNKNOWN");
                int attempt = event.attemptCount() + 1;
                repository.failed(eventId, attemptedAt, attemptedAt.plus(properties.retryDelay()),
                        attempt >= properties.maxAttempts(), "KAFKA_SEND_FAILED");
                if (witness != null && attempt >= properties.maxAttempts()) witness.exhausted();
                log.warn("Dataset v2 AUTH publication deferred eventId={} attempt={} terminal={}",
                        eventId, attempt, attempt >= properties.maxAttempts());
                return;
            }
            // Deliberately outside the send-failure catch: if this update fails, the transaction rolls
            // back and the row stays PENDING, so recovery re-sends the same stored identity/payload.
            repository.published(eventId, attemptedAt);
        });
    }
}
