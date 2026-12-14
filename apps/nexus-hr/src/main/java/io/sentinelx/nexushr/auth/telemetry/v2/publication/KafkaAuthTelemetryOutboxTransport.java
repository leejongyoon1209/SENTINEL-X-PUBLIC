package io.sentinelx.nexushr.auth.telemetry.v2.publication;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

@Component
public class KafkaAuthTelemetryOutboxTransport implements AuthTelemetryOutboxTransport {
    public static final String RUN_ID_HEADER = "sentinel-collection-run-id";
    private final KafkaTemplate<String,String> kafka;
    private final AuthTelemetryPublicationProperties properties;
    public KafkaAuthTelemetryOutboxTransport(KafkaTemplate<String,String> kafka,
            AuthTelemetryPublicationProperties properties) { this.kafka=kafka; this.properties=properties; }
    @Override public void publish(AuthTelemetryOutboxRepository.Pending event) {
        try {
            ProducerRecord<String,String> record = new ProducerRecord<>(event.topic(), event.key(), event.payload());
            record.headers().add(RUN_ID_HEADER, event.runId().toString().getBytes(StandardCharsets.US_ASCII));
            kafka.send(record).get(properties.publishTimeout().toMillis(), TimeUnit.MILLISECONDS);
        } catch (Exception exception) {
            throw new AuthTelemetryPublicationException(exception);
        }
    }
}
