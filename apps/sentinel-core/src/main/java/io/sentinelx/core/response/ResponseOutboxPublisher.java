package io.sentinelx.core.response;

import java.time.Clock;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

@Component
@ConditionalOnExpression("${sentinel.response.policy-enabled:true} && ${sentinel.response.outbox-publisher-enabled:true}")
public class ResponseOutboxPublisher {
    private static final Logger log = LoggerFactory.getLogger(ResponseOutboxPublisher.class);
    private final ResponseRepository repository;
    private final ResponseProperties properties;
    private final KafkaTemplate<String, String> kafka;
    private final Clock clock;
    private final TransactionTemplate transactions;
    public ResponseOutboxPublisher(ResponseRepository repository, ResponseProperties properties,
            KafkaTemplate<String, String> kafka, Clock clock, TransactionTemplate transactions) {
        this.repository = repository; this.properties = properties; this.kafka = kafka;
        this.clock = clock; this.transactions = transactions;
    }

    @Scheduled(fixedDelayString = "${sentinel.response.outbox-poll-interval:PT1S}")
    public void publishPending() {
        for (var id : repository.findPendingIds(properties.outboxBatchSize())) {
            transactions.executeWithoutResult(status -> repository.lockPending(id).ifPresent(event -> {
                var attemptedAt = clock.instant();
                try {
                    kafka.send(event.topic(), event.commandId().toString(), event.payload())
                            .get(properties.publishTimeout().toMillis(), TimeUnit.MILLISECONDS);
                    repository.markPublished(id, attemptedAt);
                } catch (Exception exception) {
                    repository.markFailed(id, attemptedAt);
                    log.warn("Response command publication deferred commandId={} attempt={} failureType={}",
                            event.commandId(), event.attempts() + 1, exception.getClass().getSimpleName());
                }
            }));
        }
    }
}
