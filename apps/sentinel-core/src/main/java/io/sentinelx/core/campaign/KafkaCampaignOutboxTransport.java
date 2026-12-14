package io.sentinelx.core.campaign;

import java.util.concurrent.TimeUnit;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(name = "sentinel.campaign.enabled", matchIfMissing = true)
public class KafkaCampaignOutboxTransport implements CampaignOutboxTransport {
    private final KafkaTemplate<String, String> kafkaTemplate;
    private final CampaignProperties properties;

    public KafkaCampaignOutboxTransport(
            KafkaTemplate<String, String> kafkaTemplate,
            CampaignProperties properties) {
        this.kafkaTemplate = kafkaTemplate;
        this.properties = properties;
    }

    @Override
    public void publish(CampaignOutboxEvent event) {
        try {
            kafkaTemplate.send(event.topic(), event.aggregateId().toString(), event.payload())
                    .get(properties.publishTimeout().toMillis(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new CampaignPublicationException("campaign outbox publication interrupted", exception);
        } catch (Exception exception) {
            throw new CampaignPublicationException("campaign outbox publication failed", exception);
        }
    }
}
