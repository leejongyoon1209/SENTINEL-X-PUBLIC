package io.sentinelx.nexushr.auth.telemetry.v2.database;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

@Component
final class KafkaDatabaseTelemetryOutboxTransport implements DatabaseTelemetryOutboxTransport{
    private final KafkaTemplate<String,String> kafka;private final DatabaseTelemetryProperties properties;
    KafkaDatabaseTelemetryOutboxTransport(KafkaTemplate<String,String> kafka,DatabaseTelemetryProperties properties){this.kafka=kafka;this.properties=properties;}
    @Override public void publish(DatabaseTelemetryOutboxRepository.Pending event){try{var record=new ProducerRecord<String,String>(event.topic(),event.key(),event.payload());record.headers().add("sentinel-collection-run-id",event.runId().toString().getBytes(StandardCharsets.US_ASCII));kafka.send(record).get(properties.publishTimeout().toMillis(),TimeUnit.MILLISECONDS);}catch(Exception exception){Thread.currentThread().interrupt();throw new IllegalStateException("DATABASE telemetry publication failed");}}
}
