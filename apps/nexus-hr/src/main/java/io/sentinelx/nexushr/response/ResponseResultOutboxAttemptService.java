package io.sentinelx.nexushr.response;

import java.time.Clock;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ResponseResultOutboxAttemptService {
    private static final Logger log=LoggerFactory.getLogger(ResponseResultOutboxAttemptService.class);
    private final ResponseResultRepository repository;
    private final ResponseResultOutboxTransport transport;
    private final Clock clock;
    public ResponseResultOutboxAttemptService(ResponseResultRepository repository,
            ResponseResultOutboxTransport transport,Clock clock) {
        this.repository=repository; this.transport=transport; this.clock=clock;
    }
    @Transactional
    public void publish(UUID eventId) {
        repository.lockPending(eventId).ifPresent(result->{
            var attemptedAt=clock.instant();
            try {
                transport.publish(result);
                repository.markPublished(eventId,attemptedAt);
            } catch (ResponseResultPublicationException exception) {
                repository.markFailed(eventId,attemptedAt);
                log.warn("Response result publication deferred eventId={} commandId={} attempt={} failureType={}",
                        result.eventId(),result.commandId(),result.attemptCount()+1,exception.getClass().getSimpleName());
            }
        });
    }
}
