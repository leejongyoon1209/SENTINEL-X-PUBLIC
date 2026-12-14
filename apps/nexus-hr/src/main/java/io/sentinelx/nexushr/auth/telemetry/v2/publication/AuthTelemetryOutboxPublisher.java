package io.sentinelx.nexushr.auth.telemetry.v2.publication;

import java.time.Clock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnExpression("${nexus.telemetry-v2.auth-publication.enabled:false} && "
        + "${nexus.telemetry-v2.auth-publication.publisher-enabled:false}")
public class AuthTelemetryOutboxPublisher {
    private static final Logger log = LoggerFactory.getLogger(AuthTelemetryOutboxPublisher.class);
    private final AuthTelemetryOutboxRepository repository;
    private final AuthTelemetryOutboxAttemptService attempts;
    private final AuthTelemetryPublicationProperties properties;
    private final Clock clock;
    public AuthTelemetryOutboxPublisher(AuthTelemetryOutboxRepository repository,
            AuthTelemetryOutboxAttemptService attempts, AuthTelemetryPublicationProperties properties, Clock clock) {
        this.repository=repository; this.attempts=attempts; this.properties=properties; this.clock=clock;
    }
    @Scheduled(fixedDelayString="${nexus.telemetry-v2.auth-publication.poll-interval:PT1S}")
    public void publishPending() {
        for (var id : repository.pendingIds(clock.instant(), properties.batchSize())) {
            try { attempts.publish(id); }
            catch (RuntimeException exception) {
                log.error("Dataset v2 AUTH outbox transaction failed eventId={} failureType={}",
                        id, exception.getClass().getSimpleName());
            }
        }
    }
}
