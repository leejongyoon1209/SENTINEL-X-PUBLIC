package io.sentinelx.collector.telemetry;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.common.header.Header;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.support.Acknowledgment;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(prefix="sentinel.telemetry-v2.collector", name="enabled", havingValue="true")
public class KafkaAuthTelemetryListener {
    static final String RUN_ID_HEADER="sentinel-collection-run-id";
    private final CollectorDeliveryLedger ledger;
    private final TelemetryCollectorCore core;
    private final OffsetEvidenceStore offsets;
    private final AuthCollectorProperties properties;
    public KafkaAuthTelemetryListener(TelemetryCollectorCore core, OffsetEvidenceStore offsets, AuthCollectorProperties properties) {
        this(core, offsets, properties, new CollectorDeliveryLedger());
    }
    @org.springframework.beans.factory.annotation.Autowired
    public KafkaAuthTelemetryListener(TelemetryCollectorCore core, OffsetEvidenceStore offsets, AuthCollectorProperties properties,
            CollectorDeliveryLedger ledger) {
        this.core = core; this.offsets = offsets; this.properties = properties; this.ledger = ledger;
    }

    @KafkaListener(topics="${sentinel.telemetry-v2.collector.auth-topic:sentinel.telemetry.v2.auth}",
            groupId="${sentinel.telemetry-v2.collector.consumer-group:event-collector-auth-v2}")
    public void receive(ConsumerRecord<String, byte[]> record, Acknowledgment acknowledgment) {
        TransportMetadata transport = new TransportMetadata(record.topic(), record.partition(), record.offset());
        CollectorDeliveryLedger.Delivery delivery = null;
        try {
            delivery = ledger.observe(record, properties.collectionRunId());
            if (delivery != null) delivery.storeIntent();
            IngestResult result;
            Header header = record.headers().lastHeader(KafkaAuthTelemetryListener.RUN_ID_HEADER);
            byte[] expected = properties.collectionRunId().toString().getBytes(StandardCharsets.US_ASCII);
            if (delivery != null && delivery.foreignTenant())
                result = core.rejectTransport(record.value(), transport, "RESEARCH_TENANT_MISMATCH");
            else if (header == null || !KafkaAuthTelemetryListener.validRunHeader(header))
                result = core.rejectTransport(record.value(), transport, "COLLECTION_RUN_MISMATCH");
            else if (!Arrays.equals(header.value(), expected))
                result = core.isolateForeignTransport(TelemetrySource.AUTH, transport, record.value());
            else result = core.ingest(record.value(), transport);
            if (delivery != null) delivery.stored(core.deliveryProof(result));
            offsets.processed(transport, result);
            if (delivery == null) acknowledgment.acknowledge();
            else delivery.acknowledge(acknowledgment::acknowledge);
            offsets.acknowledgementRequested(record.topic(), record.partition(), record.offset());
        } catch (RuntimeException exception) {
            if (delivery != null) {
                try { delivery.failed(); } catch (RuntimeException secondary) { exception.addSuppressed(secondary); }
            }
            try { offsets.collectorFailure(record.topic(), record.partition()); }
            catch (RuntimeException secondary) { exception.addSuppressed(secondary); }
            throw exception;
        }
    }

    static boolean validRunHeader(Header header) {
        try { UUID.fromString(new String(header.value(), StandardCharsets.US_ASCII)); return true; }
        catch (RuntimeException exception) { return false; }
    }
}
