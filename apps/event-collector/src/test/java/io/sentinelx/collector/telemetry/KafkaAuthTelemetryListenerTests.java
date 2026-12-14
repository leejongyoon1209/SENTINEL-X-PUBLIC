package io.sentinelx.collector.telemetry;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.junit.jupiter.api.Test;
import org.springframework.kafka.support.Acknowledgment;

class KafkaAuthTelemetryListenerTests {
    private static final UUID RUN = UUID.fromString("90000000-0000-4000-8000-000000000001");
    private final TelemetryCollectorCore core = mock(TelemetryCollectorCore.class);
    private final OffsetEvidenceStore offsets = mock(OffsetEvidenceStore.class);
    private final Acknowledgment acknowledgement = mock(Acknowledgment.class);
    private final AuthCollectorProperties properties = new AuthCollectorProperties(
            true, RUN, Path.of("build", "test-application-collector"), "a".repeat(64), "test",
            Instant.parse("2026-10-06T00:00:00Z"), "source-v2", "epoch", "actor-v2", "epoch",
            "account-v2", "epoch", "instance-v2", "epoch", null, null, null, null, null, null, false);

    @Test
    void runMismatchIsPrivacySafelyRejectedBeforeDurableOffsetAndAcknowledgement() {
        var record = record();
        record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,
                "90000000-0000-4000-8000-000000000099".getBytes(StandardCharsets.US_ASCII));
        var result = new IngestResult(IngestResult.Status.QUARANTINED, "COLLECTION_RUN_MISMATCH", Path.of("safe"));
        when(core.isolateForeignTransport(any(), any(), any())).thenReturn(result);

        listener().receive(record, acknowledgement);

        var order = inOrder(core, offsets, acknowledgement);
        order.verify(core).isolateForeignTransport(any(), any(), any());
        order.verify(offsets).processed(any(), eq(result));
        order.verify(acknowledgement).acknowledge();
        order.verify(offsets).acknowledgementRequested(record.topic(), record.partition(), record.offset());
        verify(core, never()).ingest(any(), any());
    }

    @Test
    void offsetStoreFailurePreventsAcknowledgementAndRecordsCollectorFailure() {
        var record = record();
        record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER,
                RUN.toString().getBytes(StandardCharsets.US_ASCII));
        var result = new IngestResult(IngestResult.Status.ACCEPTED, "ACCEPTED", Path.of("safe"));
        when(core.ingest(any(), any())).thenReturn(result);
        doThrow(new RuntimeException("synthetic offset failure")).when(offsets).processed(any(), eq(result));

        assertThatThrownBy(() -> listener().receive(record, acknowledgement)).isInstanceOf(RuntimeException.class);
        verify(acknowledgement, never()).acknowledge();
        verify(offsets).collectorFailure(record.topic(), record.partition());
    }

    @Test
    void missingOrMalformedHeaderIsNotClassifiedAsForeign() {
        var missing = record();
        when(core.rejectTransport(any(), any(), any())).thenReturn(
                new IngestResult(IngestResult.Status.QUARANTINED, "COLLECTION_RUN_MISMATCH", Path.of("safe")));
        listener().receive(missing, acknowledgement);
        var malformed = record();
        malformed.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER, "not-a-uuid".getBytes(StandardCharsets.US_ASCII));
        listener().receive(malformed, acknowledgement);
        verify(core, org.mockito.Mockito.times(2)).rejectTransport(any(), any(), any());
        verify(core, never()).isolateForeignTransport(any(), any(), any());
    }

    private KafkaAuthTelemetryListener listener() {
        return new KafkaAuthTelemetryListener(core, offsets, properties);
    }

    private static ConsumerRecord<String, byte[]> record() {
        return new ConsumerRecord<>(AuthTopic.NAME, 0, 7L, "key", "{}".getBytes(StandardCharsets.UTF_8));
    }

    private static final class AuthTopic {
        private static final String NAME = "sentinel.telemetry.v2.application";
    }
}
