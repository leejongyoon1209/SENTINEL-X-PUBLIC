package io.sentinelx.collector.telemetry;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.junit.jupiter.api.Test;
import org.springframework.kafka.support.Acknowledgment;

class KafkaSystemResourceTelemetryListenerTests {
    private static final UUID RUN = UUID.fromString("90000000-0000-4000-8000-000000000001");
    private final TelemetryCollectorCore core = mock(TelemetryCollectorCore.class);
    private final OffsetEvidenceStore offsets = mock(OffsetEvidenceStore.class);
    private final Acknowledgment ack = mock(Acknowledgment.class);
    private final AuthCollectorProperties properties = new AuthCollectorProperties(true, RUN,
            Path.of("build", "test-system-resource-collector"), "a".repeat(64), "test",
            Instant.parse("2026-10-07T00:00:00Z"), "source-v2", "epoch", "actor-v2", "epoch",
            "account-v2", "epoch", "instance-v2", "epoch", null, null, null, null, null, null, false);

    @Test void durableEvidenceAndOffsetPrecedeAcknowledgement() {
        var record = record();
        record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,
                RUN.toString().getBytes(StandardCharsets.US_ASCII));
        var result = new IngestResult(IngestResult.Status.ACCEPTED, "ACCEPTED", Path.of("safe"));
        when(core.ingest(any(), any())).thenReturn(result);
        listener().receive(record, ack);
        var order = inOrder(core, offsets, ack);
        order.verify(core).ingest(any(), any());
        order.verify(offsets).processed(any(), eq(result));
        order.verify(ack).acknowledge();
        order.verify(offsets).acknowledgementRequested(record.topic(), record.partition(), record.offset());
    }

    @Test void runMismatchUsesSafeQuarantinePath() {
        var record = record();
        record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,
                "11111111-1111-1111-1111-111111111111".getBytes(StandardCharsets.US_ASCII));
        var result = new IngestResult(IngestResult.Status.QUARANTINED,
                "COLLECTION_RUN_MISMATCH", Path.of("safe"));
        when(core.isolateForeignTransport(any(), any(), any())).thenReturn(result);
        listener().receive(record, ack);
        verify(core, never()).ingest(any(), any());
        verify(core).isolateForeignTransport(any(), any(), any());
    }

    @Test void offsetFailurePreventsAck() {
        var record = record();
        record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,
                RUN.toString().getBytes(StandardCharsets.US_ASCII));
        var result = new IngestResult(IngestResult.Status.ACCEPTED, "ACCEPTED", Path.of("safe"));
        when(core.ingest(any(), any())).thenReturn(result);
        doThrow(new RuntimeException("synthetic")).when(offsets).processed(any(), eq(result));
        assertThatThrownBy(() -> listener().receive(record, ack)).isInstanceOf(RuntimeException.class);
        verify(ack, never()).acknowledge();
        verify(offsets).collectorFailure(record.topic(), record.partition());
    }

    private KafkaSystemResourceTelemetryListener listener() {
        return new KafkaSystemResourceTelemetryListener(core, offsets, properties);
    }
    private static ConsumerRecord<String, byte[]> record() {
        return new ConsumerRecord<>("sentinel.telemetry.v2.system-resource", 0, 9L, "key",
                "{}".getBytes(StandardCharsets.UTF_8));
    }
}
