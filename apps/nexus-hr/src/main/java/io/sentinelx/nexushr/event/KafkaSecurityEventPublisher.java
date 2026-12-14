package io.sentinelx.nexushr.event;

import tools.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

@Component
@EnableConfigurationProperties(SecurityEventProperties.class)
public class KafkaSecurityEventPublisher implements SecurityEventPublisher {
    private static final Logger log = LoggerFactory.getLogger(KafkaSecurityEventPublisher.class);
    private final KafkaTemplate<String, String> kafkaTemplate;
    private final ObjectMapper objectMapper;
    private final SecurityEventProperties properties;

    public KafkaSecurityEventPublisher(
            KafkaTemplate<String, String> kafkaTemplate, ObjectMapper objectMapper, SecurityEventProperties properties) {
        this.kafkaTemplate = kafkaTemplate;
        this.objectMapper = objectMapper;
        this.properties = properties;
    }

    @Override
    public void publish(SecurityApplicationEvent event) {
        try {
            String json = objectMapper.writeValueAsString(event);
            kafkaTemplate.send(properties.topic(), event.tenantId() == null ? event.eventId() : event.tenantId(), json)
                    .whenComplete((result, failure) -> {
                        if (failure != null) {
                            log.error("Security event publication failed eventId={} eventType={} failureType={}",
                                    event.eventId(), event.eventType(), failure.getClass().getSimpleName());
                        }
                    });
        } catch (RuntimeException failure) {
            log.error("Security event publication failed eventId={} eventType={} failureType={}",
                    event.eventId(), event.eventType(), failure.getClass().getSimpleName());
        }
    }
}
