package io.sentinelx.nexushr.event;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

@Component
public class TransactionalSecurityEventEmitter {
    private static final Logger log = LoggerFactory.getLogger(TransactionalSecurityEventEmitter.class);
    private final SecurityEventPublisher publisher;

    public TransactionalSecurityEventEmitter(SecurityEventPublisher publisher) {
        this.publisher = publisher;
    }

    public void immediately(SecurityApplicationEvent event) {
        publishSafely(event);
    }

    public void afterCommit(SecurityApplicationEvent event) {
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            publishSafely(event);
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                publishSafely(event);
            }
        });
    }

    private void publishSafely(SecurityApplicationEvent event) {
        try {
            publisher.publish(event);
        } catch (RuntimeException failure) {
            log.error("Security event publication failed eventId={} eventType={} failureType={}",
                    event.eventId(), event.eventType(), failure.getClass().getSimpleName());
        }
    }
}
