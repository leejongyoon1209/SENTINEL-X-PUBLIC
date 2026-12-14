package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import java.time.Clock;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnExpression("${nexus.telemetry-v2.system-resource-publication.enabled:false} && ${nexus.telemetry-v2.system-resource-publication.publisher-enabled:false}")
final class SystemResourceTelemetryOutboxPublisher {
    private static final org.slf4j.Logger log =
            org.slf4j.LoggerFactory.getLogger(SystemResourceTelemetryOutboxPublisher.class);
    private final SystemResourceTelemetryOutboxRepository repository;
    private final SystemResourceTelemetryOutboxAttemptService attempts;
    private final SystemResourceTelemetryProperties properties;
    private final Clock clock;
    SystemResourceTelemetryOutboxPublisher(SystemResourceTelemetryOutboxRepository repository,
            SystemResourceTelemetryOutboxAttemptService attempts, SystemResourceTelemetryProperties properties,
            Clock clock) { this.repository = repository; this.attempts = attempts;
        this.properties = properties; this.clock = clock; }
    @Scheduled(fixedDelayString = "${nexus.telemetry-v2.system-resource-publication.poll-interval:PT1S}")
    void publishPending() {
        for (var id : repository.pendingIds(clock.instant(), properties.batchSize())) {
            try { attempts.publish(id); }
            catch (RuntimeException exception) {
                log.error("Dataset v2 SYSTEM_RESOURCE outbox transaction failed eventId={} failureCategory=OUTBOX_TRANSACTION_FAILED", id);
            }
        }
    }
}
