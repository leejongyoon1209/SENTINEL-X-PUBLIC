package io.sentinelx.collector.telemetry;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;
import java.util.stream.Stream;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.kafka.support.Acknowledgment;

class KafkaTelemetryHeaderMatrixTests {
    private static final UUID ACTIVE = UUID.fromString("90000000-0000-4000-8000-000000000001");
    private static final UUID FOREIGN = UUID.fromString("90000000-0000-4000-8000-000000000099");
    private static final AuthCollectorProperties PROPERTIES = new AuthCollectorProperties(true, ACTIVE,
            Path.of("build", "matrix"), "a".repeat(64), "test", Instant.parse("2026-10-06T00:00:00Z"),
            "source-v2", "epoch", "actor-v2", "epoch", "account-v2", "epoch", "instance-v2", "epoch",
            null, null, null, null, null, null, false);

    static Stream<Arguments> matrix() {
        return Stream.of("AUTH", "HTTP_REQUEST", "HTTP_RESPONSE", "APPLICATION", "DATABASE", "SYSTEM_RESOURCE")
                .flatMap(source -> Stream.of("MISSING", "MALFORMED", "ACTIVE", "FOREIGN")
                        .map(state -> Arguments.of(source, state)));
    }

    @ParameterizedTest(name = "{0} / {1}")
    @MethodSource("matrix")
    void headerMatrix(String source, String state) {
        TelemetryCollectorCore core = mock(TelemetryCollectorCore.class);
        OffsetEvidenceStore offsets = mock(OffsetEvidenceStore.class);
        Acknowledgment ack = mock(Acknowledgment.class);
        IngestResult result = new IngestResult(IngestResult.Status.ACCEPTED, "ACCEPTED", Path.of("safe"));
        IngestResult rejected = new IngestResult(IngestResult.Status.QUARANTINED, "COLLECTION_RUN_MISMATCH", Path.of("safe"));
        when(core.ingest(any(), any())).thenReturn(result);
        when(core.rejectTransport(any(), any(), any())).thenReturn(rejected);
        when(core.isolateForeignTransport(any(), any(), any())).thenReturn(rejected);
        ConsumerRecord<String, byte[]> record = record(source, state);
        receiver(source, core, offsets).receive(record, ack);
        if (state.equals("ACTIVE")) {
            verify(core).ingest(any(), any()); verify(core, never()).isolateForeignTransport(any(), any(), any());
            verify(core, never()).rejectTransport(any(), any(), any());
        } else if (state.equals("FOREIGN")) {
            verify(core).isolateForeignTransport(any(), any(), any()); verify(core, never()).ingest(any(), any());
            verify(core, never()).rejectTransport(any(), any(), any());
            verify(offsets).processed(any(), any()); verify(ack).acknowledge();
            verify(offsets).acknowledgementRequested(record.topic(), record.partition(), record.offset());
        } else {
            verify(core).rejectTransport(any(), any(), any());
            verify(core, never()).isolateForeignTransport(any(), any(), any());
            verify(core, never()).ingest(any(), any());
        }
    }

    private Receiver receiver(String source, TelemetryCollectorCore core, OffsetEvidenceStore offsets) {
        return switch (source) {
            case "AUTH" -> new KafkaAuthTelemetryListener(core, offsets, PROPERTIES)::receive;
            case "APPLICATION" -> new KafkaApplicationTelemetryListener(core, offsets, PROPERTIES)::receive;
            case "DATABASE" -> new KafkaDatabaseTelemetryListener(core, offsets, PROPERTIES)::receive;
            case "SYSTEM_RESOURCE" -> new KafkaSystemResourceTelemetryListener(core, offsets, PROPERTIES)::receive;
            default -> new KafkaHttpTelemetryListener(core, offsets, PROPERTIES)::receive;
        };
    }

    private ConsumerRecord<String, byte[]> record(String source, String state) {
        String topic = source.equals("HTTP_RESPONSE") ? "sentinel.telemetry.v2.http-response"
                : source.equals("HTTP_REQUEST") ? "sentinel.telemetry.v2.http-request"
                : "sentinel.telemetry.v2." + source.toLowerCase().replace('_', '-');
        ConsumerRecord<String, byte[]> record = new ConsumerRecord<>(topic, 0, 7L, "key", new byte[] {1, 2, 3});
        if (!state.equals("MISSING")) {
            String value = state.equals("MALFORMED") ? "not-a-uuid" : state.equals("ACTIVE") ? ACTIVE.toString() : FOREIGN.toString();
            record.headers().add(KafkaAuthTelemetryListener.RUN_ID_HEADER, value.getBytes(StandardCharsets.US_ASCII));
        }
        return record;
    }

    @FunctionalInterface private interface Receiver {
        void receive(ConsumerRecord<String, byte[]> record, Acknowledgment acknowledgement);
    }
}
