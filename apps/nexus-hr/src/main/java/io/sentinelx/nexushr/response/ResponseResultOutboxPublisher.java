package io.sentinelx.nexushr.response;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnExpression("${nexus.response.enforcement-enabled:true} && ${nexus.response.result-outbox-publisher-enabled:true}")
public class ResponseResultOutboxPublisher {
    private static final Logger log=LoggerFactory.getLogger(ResponseResultOutboxPublisher.class);
    private final ResponseResultRepository repository;
    private final ResponseResultOutboxAttemptService attempts;
    private final ResponseEnforcementProperties properties;
    public ResponseResultOutboxPublisher(ResponseResultRepository repository,
            ResponseResultOutboxAttemptService attempts,ResponseEnforcementProperties properties) {
        this.repository=repository; this.attempts=attempts; this.properties=properties;
    }
    @Scheduled(fixedDelayString="${nexus.response.result-outbox-poll-interval:PT1S}")
    public void publishPending() {
        for(var eventId:repository.findPendingIds(properties.resultOutboxBatchSize())) {
            try { attempts.publish(eventId); }
            catch(RuntimeException exception) {
                log.error("Response result outbox transaction failed eventId={} failureType={}",
                        eventId,exception.getClass().getSimpleName());
            }
        }
    }
}
