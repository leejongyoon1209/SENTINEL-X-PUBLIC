package io.sentinelx.nexushr.auth.telemetry.v2.database;

import java.time.Clock;import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;import org.springframework.scheduling.annotation.Scheduled;import org.springframework.stereotype.Component;
@Component @ConditionalOnExpression("${nexus.telemetry-v2.database-publication.enabled:false} && ${nexus.telemetry-v2.database-publication.publisher-enabled:false}")
final class DatabaseTelemetryOutboxPublisher{
    private static final org.slf4j.Logger log=org.slf4j.LoggerFactory.getLogger(DatabaseTelemetryOutboxPublisher.class);private final DatabaseTelemetryOutboxRepository repository;private final DatabaseTelemetryOutboxAttemptService attempts;private final DatabaseTelemetryProperties properties;private final Clock clock;
    DatabaseTelemetryOutboxPublisher(DatabaseTelemetryOutboxRepository repository,DatabaseTelemetryOutboxAttemptService attempts,DatabaseTelemetryProperties properties,Clock clock){this.repository=repository;this.attempts=attempts;this.properties=properties;this.clock=clock;}
    @Scheduled(fixedDelayString="${nexus.telemetry-v2.database-publication.poll-interval:PT1S}")void publishPending(){try(var ignored=DatabaseTelemetrySuppression.open()){for(var id:repository.pendingIds(clock.instant(),properties.batchSize()))try{attempts.publish(id);}catch(RuntimeException exception){log.error("Dataset v2 DATABASE outbox transaction failed eventId={} failureCategory=OUTBOX_TRANSACTION_FAILED",id);}}}
}
