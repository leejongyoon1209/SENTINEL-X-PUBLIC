package io.sentinelx.nexushr.auth.telemetry.v2.application;

import java.time.Clock;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnExpression("${nexus.telemetry-v2.application-publication.enabled:false} && ${nexus.telemetry-v2.application-publication.publisher-enabled:false}")
final class ApplicationTelemetryOutboxPublisher {
    private static final org.slf4j.Logger log=org.slf4j.LoggerFactory.getLogger(ApplicationTelemetryOutboxPublisher.class);
    private final ApplicationTelemetryOutboxRepository repository;private final ApplicationTelemetryOutboxAttemptService attempts;private final ApplicationTelemetryProperties properties;private final Clock clock;
    ApplicationTelemetryOutboxPublisher(ApplicationTelemetryOutboxRepository repository,ApplicationTelemetryOutboxAttemptService attempts,ApplicationTelemetryProperties properties,Clock clock){this.repository=repository;this.attempts=attempts;this.properties=properties;this.clock=clock;}
    @Scheduled(fixedDelayString="${nexus.telemetry-v2.application-publication.poll-interval:PT1S}")
    void publishPending(){for(var id:repository.pendingIds(clock.instant(),properties.batchSize()))try{attempts.publish(id);}catch(RuntimeException exception){log.error("Dataset v2 APPLICATION outbox transaction failed eventId={} failureCategory=OUTBOX_TRANSACTION_FAILED",id);}}
}
