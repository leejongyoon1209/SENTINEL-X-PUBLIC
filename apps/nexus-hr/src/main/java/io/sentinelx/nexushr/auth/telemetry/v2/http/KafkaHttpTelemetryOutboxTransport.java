package io.sentinelx.nexushr.auth.telemetry.v2.http;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

@Component
final class KafkaHttpTelemetryOutboxTransport implements HttpTelemetryOutboxTransport {
    private final KafkaTemplate<String,String> kafka;private final HttpTelemetryProperties properties;
    KafkaHttpTelemetryOutboxTransport(KafkaTemplate<String,String> kafka,HttpTelemetryProperties properties){this.kafka=kafka;this.properties=properties;}
    @Override public void publish(HttpTelemetryOutboxRepository.Pending event){try{
        ProducerRecord<String,String> record=new ProducerRecord<>(event.topic(),event.key(),event.payload());
        record.headers().add("sentinel-collection-run-id",event.runId().toString().getBytes(StandardCharsets.US_ASCII));
        kafka.send(record).get(properties.publishTimeout().toMillis(),TimeUnit.MILLISECONDS);
    }catch(Exception exception){throw new HttpTelemetryPublicationException(exception);}}
}
