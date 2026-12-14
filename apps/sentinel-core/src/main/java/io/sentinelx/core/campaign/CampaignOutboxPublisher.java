package io.sentinelx.core.campaign;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnExpression("${sentinel.campaign.enabled:true} && ${sentinel.campaign.outbox-publisher-enabled:true}")
public class CampaignOutboxPublisher {
    private static final Logger log = LoggerFactory.getLogger(CampaignOutboxPublisher.class);
    private final CampaignOutboxRepository repository;
    private final CampaignOutboxAttemptService attemptService;
    private final CampaignProperties properties;

    public CampaignOutboxPublisher(
            CampaignOutboxRepository repository,
            CampaignOutboxAttemptService attemptService,
            CampaignProperties properties) {
        this.repository = repository;
        this.attemptService = attemptService;
        this.properties = properties;
    }

    @Scheduled(fixedDelayString = "${sentinel.campaign.outbox-poll-interval:PT1S}")
    public void publishPending() {
        for (var eventId : repository.findPublishableIds(properties.outboxBatchSize())) {
            try {
                attemptService.publish(eventId);
            } catch (RuntimeException exception) {
                log.error("Campaign outbox attempt transaction failed eventId={} failureType={}",
                        eventId, exception.getClass().getSimpleName());
            }
        }
    }
}
