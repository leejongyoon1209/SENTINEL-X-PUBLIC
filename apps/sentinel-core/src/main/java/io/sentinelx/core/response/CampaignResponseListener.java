package io.sentinelx.core.response;

import java.time.Clock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.support.Acknowledgment;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnExpression("${sentinel.response.policy-enabled:true} && ${sentinel.response.consumer-enabled:true}")
public class CampaignResponseListener {
    private static final Logger log = LoggerFactory.getLogger(CampaignResponseListener.class);
    private final CampaignSnapshotParser parser;
    private final ResponseService service;
    private final Clock clock;
    public CampaignResponseListener(CampaignSnapshotParser parser, ResponseService service, Clock clock) {
        this.parser = parser; this.service = service; this.clock = clock;
    }
    @KafkaListener(topics = "${sentinel.response.input-topic}", groupId = "${sentinel.response.consumer-group}")
    public void receive(String payload, Acknowledgment acknowledgment) {
        try {
            service.process(parser.parse(payload), clock.instant());
            acknowledgment.acknowledge();
        } catch (IllegalArgumentException exception) {
            log.warn("Skipping invalid Campaign response input failureType={}", exception.getClass().getSimpleName());
            acknowledgment.acknowledge();
        }
    }
}
