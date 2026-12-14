package io.sentinelx.nexushr.response;

import java.util.concurrent.TimeUnit;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

@Component
public class KafkaResponseResultOutboxTransport implements ResponseResultOutboxTransport {
    private final KafkaTemplate<String,String> kafka;
    private final ResponseEnforcementProperties properties;
    public KafkaResponseResultOutboxTransport(KafkaTemplate<String,String> kafka,ResponseEnforcementProperties properties) {
        this.kafka=kafka; this.properties=properties;
    }
    @Override public void publish(ResponseResultRepository.PendingResult result) {
        try {
            kafka.send(result.topic(),result.commandId().toString(),result.payload())
                    .get(properties.publishTimeout().toMillis(),TimeUnit.MILLISECONDS);
        } catch (Exception exception) {
            throw new ResponseResultPublicationException(exception);
        }
    }
}
