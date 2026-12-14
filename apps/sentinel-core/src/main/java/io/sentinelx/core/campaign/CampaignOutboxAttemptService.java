package io.sentinelx.core.campaign;

import java.time.Clock;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@ConditionalOnProperty(name = "sentinel.campaign.enabled", matchIfMissing = true)
public class CampaignOutboxAttemptService {
    private static final Logger log = LoggerFactory.getLogger(CampaignOutboxAttemptService.class);
    private final CampaignOutboxRepository repository;
    private final CampaignOutboxTransport transport;
    private final Clock clock;

    public CampaignOutboxAttemptService(
            CampaignOutboxRepository repository,
            CampaignOutboxTransport transport,
            Clock clock) {
        this.repository = repository;
        this.transport = transport;
        this.clock = clock;
    }

    @Transactional
    public void publish(UUID eventId) {
        repository.findPendingByIdForUpdateSkipLocked(eventId).ifPresent(event -> {
            var attemptedAt = clock.instant();
            try {
                transport.publish(event);
                repository.markPublished(event.eventId(), attemptedAt);
            } catch (CampaignPublicationException exception) {
                repository.markFailed(event.eventId(), attemptedAt);
                log.warn(
                        "Campaign outbox publication deferred eventId={} campaignId={} revision={} action={} attempt={} failureType={}",
                        event.eventId(), event.aggregateId(), event.campaignRevision(), event.eventAction(),
                        event.attemptCount() + 1, exception.getClass().getSimpleName());
            }
        });
    }
}
