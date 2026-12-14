package io.sentinelx.nexushr.auth.telemetry.v2.http;

import java.time.Clock;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnExpression("${nexus.telemetry-v2.http-publication.enabled:false} && ${nexus.telemetry-v2.http-publication.publisher-enabled:false}")
class HttpTelemetryOutboxPublisher {
    private static final org.slf4j.Logger log=org.slf4j.LoggerFactory.getLogger(HttpTelemetryOutboxPublisher.class);
    private final HttpTelemetryOutboxRepository repository; private final HttpTelemetryOutboxAttemptService attempts;
    private final HttpTelemetryProperties properties; private final Clock clock;
    HttpTelemetryOutboxPublisher(HttpTelemetryOutboxRepository repository,HttpTelemetryOutboxAttemptService attempts,HttpTelemetryProperties properties,Clock clock){this.repository=repository;this.attempts=attempts;this.properties=properties;this.clock=clock;}
    @Scheduled(fixedDelayString="${nexus.telemetry-v2.http-publication.poll-interval:PT1S}")
    void publishPending(){for(UUID id:repository.pendingIds(clock.instant(),properties.batchSize()))try{attempts.publish(id);}catch(RuntimeException exception){log.error("Dataset v2 HTTP outbox transaction failed eventId={} failureType={}",id,exception.getClass().getSimpleName());}}
}
