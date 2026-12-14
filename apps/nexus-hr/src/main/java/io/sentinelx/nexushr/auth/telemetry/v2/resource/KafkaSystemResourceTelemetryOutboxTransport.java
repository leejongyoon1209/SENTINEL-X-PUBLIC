package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

@Component
final class KafkaSystemResourceTelemetryOutboxTransport implements SystemResourceTelemetryOutboxTransport {
    private final KafkaTemplate<String, String> kafka;
    private final SystemResourceTelemetryProperties properties;
    KafkaSystemResourceTelemetryOutboxTransport(KafkaTemplate<String, String> kafka,
            SystemResourceTelemetryProperties properties) { this.kafka = kafka; this.properties = properties; }
    @Override public void publish(SystemResourceTelemetryOutboxRepository.Pending event) {
        try {
            var record = new ProducerRecord<String, String>(event.topic(), event.key(), event.payload());
            record.headers().add("sentinel-collection-run-id",
                    event.runId().toString().getBytes(StandardCharsets.US_ASCII));
            kafka.send(record).get(properties.publishTimeout().toMillis(), TimeUnit.MILLISECONDS);
        } catch (Exception exception) {
            if (exception instanceof InterruptedException) Thread.currentThread().interrupt();
            throw new IllegalStateException("SYSTEM_RESOURCE telemetry publication failed");
        }
    }
}
