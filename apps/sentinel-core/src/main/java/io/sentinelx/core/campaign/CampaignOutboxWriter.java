package io.sentinelx.core.campaign;

import java.time.Instant;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

@Component
@ConditionalOnProperty(name = "sentinel.campaign.enabled", matchIfMissing = true)
public class CampaignOutboxWriter {
    private final CampaignOutboxRepository repository;
    private final ObjectMapper objectMapper;
    private final CampaignProperties properties;

    public CampaignOutboxWriter(
            CampaignOutboxRepository repository,
            ObjectMapper objectMapper,
            CampaignProperties properties) {
        this.repository = repository;
        this.objectMapper = objectMapper;
        this.properties = properties;
    }

    public CampaignEvent append(CampaignMutation mutation, Instant createdAt) {
        CampaignEvent event = CampaignEvent.from(mutation, createdAt, properties.environment());
        String payload;
        try {
            payload = objectMapper.writeValueAsString(event);
        } catch (Exception exception) {
            throw new IllegalStateException("campaign outbox serialization failed", exception);
        }
        repository.insert(event, properties.outputTopic(), payload, createdAt);
        return event;
    }
}
