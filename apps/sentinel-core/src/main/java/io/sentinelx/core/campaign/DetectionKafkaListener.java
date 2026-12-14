package io.sentinelx.core.campaign;

import java.time.Clock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.support.Acknowledgment;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnExpression("${sentinel.campaign.enabled:true} && ${sentinel.campaign.consumer-enabled:true}")
public class DetectionKafkaListener {
    private static final Logger log = LoggerFactory.getLogger(DetectionKafkaListener.class);
    private final DetectionEventParser parser;
    private final CampaignService service;
    private final Clock clock;

    public DetectionKafkaListener(
            DetectionEventParser parser,
            CampaignService service,
            Clock clock) {
        this.parser = parser;
        this.service = service;
        this.clock = clock;
    }

    @KafkaListener(
            topics = "${sentinel.campaign.input-topic}",
            groupId = "${sentinel.campaign.consumer-group}")
    public void receive(String payload, Acknowledgment acknowledgment) {
        DetectionEvent detection;
        try {
            detection = parser.parse(payload);
        } catch (DetectionRejectedException exception) {
            log.warn("Skipping invalid or unsupported detection reasonType={}",
                    DetectionRejectedException.class.getSimpleName());
            acknowledgment.acknowledge();
            return;
        }

        service.process(detection, clock.instant());
        acknowledgment.acknowledge();
    }
}
