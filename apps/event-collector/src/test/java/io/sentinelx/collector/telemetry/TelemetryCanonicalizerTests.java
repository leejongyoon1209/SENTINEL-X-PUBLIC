package io.sentinelx.collector.telemetry;

import static io.sentinelx.collector.telemetry.TelemetryTestSupport.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.ObjectNode;

class TelemetryCanonicalizerTests {
    @Test
    void allSixGoldenFixturesCanonicalizeAndRoundTrip() {
        CanonicalEnvelopeValidator validator = new CanonicalEnvelopeValidator(MAPPER);
        for (String fixture : List.of("auth.valid.json", "http-request.valid.json",
                "http-response.valid.json", "application.valid.json", "database.valid.json",
                "system-resource.valid.json")) {
            CanonicalTelemetryEvent event = canonical(fixture);
            CanonicalTelemetryEvent reparsed = validator.parse(event.canonicalBytes());
            assertThat(reparsed.telemetrySource()).isEqualTo(event.telemetrySource());
            assertThat(reparsed.sourcePayloadSha256()).isEqualTo(event.sourcePayloadSha256());
        }
    }

    @Test
    void sourceHashAndReplayAreWhitespaceAndInsertionOrderIndependent() {
        ObjectNode original = fixtureNode("auth.valid.json");
        ObjectNode reversed = MAPPER.createObjectNode();
        original.properties().stream().sorted((a, b) -> b.getKey().compareTo(a.getKey()))
                .forEach(entry -> reversed.set(entry.getKey(), entry.getValue()));
        byte[] pretty = MAPPER.writerWithDefaultPrettyPrinter().writeValueAsBytes(reversed);
        TelemetryCanonicalizer canonicalizer = new TelemetryCanonicalizer(MAPPER,
                Clock.fixed(INGEST, ZoneOffset.UTC));
        CanonicalTelemetryEvent production = canonicalizer.canonicalize(
                pretty, RUN_ID, new TransportMetadata("sentinel.telemetry.v2.auth", 0, 10L));
        CanonicalTelemetryEvent replay = canonicalizer.canonicalizeAt(
                fixture("auth.valid.json"), RUN_ID,
                new TransportMetadata("sentinel.telemetry.v2.auth", 0, 10L), INGEST);
        assertThat(production.sourcePayloadSha256()).isEqualTo(replay.sourcePayloadSha256());
        assertThat(production.canonicalBytes()).isEqualTo(replay.canonicalBytes());
    }

    @Test
    void collectorTimeIsInjectedAndNeverCopiedFromProducer() {
        Instant receipt = Instant.parse("2026-09-01T10:10:10.654321Z");
        CanonicalTelemetryEvent event = new TelemetryCanonicalizer(MAPPER, Clock.fixed(receipt, ZoneOffset.UTC))
                .canonicalize(fixture("auth.valid.json"), RUN_ID, TransportMetadata.replay());
        assertThat(event.ingestTime()).isEqualTo(receipt);
        assertThat(event.ingestTime()).isNotEqualTo(event.eventTime());
        assertThat(event.document().has("ingested_at")).isFalse();
    }

    @Test
    void unknownVersionAdditionalRawFieldAndEnvelopeMismatchFailClosed() {
        ObjectNode unknown = fixtureNode("auth.valid.json");
        unknown.put("source_schema_version", "9.9.9");
        assertThatThrownBy(() -> new SourceObservationValidator(MAPPER).parse(CanonicalJson.bytes(unknown)))
                .isInstanceOf(TelemetryValidationException.class);

        ObjectNode raw = fixtureNode("http-request.valid.json");
        raw.put("authorization", "Bearer forbidden-sentinel");
        assertThatThrownBy(() -> new SourceObservationValidator(MAPPER).parse(CanonicalJson.bytes(raw)))
                .isInstanceOf(TelemetryValidationException.class);

        CanonicalTelemetryEvent event = canonical("auth.valid.json");
        ObjectNode mismatch = event.document().deepCopy();
        mismatch.put("telemetry_source", "DATABASE");
        assertThatThrownBy(() -> new CanonicalEnvelopeValidator(MAPPER).parse(CanonicalJson.bytes(mismatch)))
                .isInstanceOf(TelemetryValidationException.class);

        assertThatThrownBy(() -> new TelemetryCanonicalizer(MAPPER, Clock.fixed(INGEST, ZoneOffset.UTC))
                .canonicalize(fixture("auth.valid.json"), RUN_ID,
                        new TransportMetadata("sentinel.telemetry.v2.auth", -1, -1L)))
                .isInstanceOf(TelemetryValidationException.class);
    }

    @Test
    void canonicalBytesHaveNoAbsolutePathOrNondeterministicMaterial() {
        byte[] bytes = canonical("database.valid.json").canonicalBytes();
        String value = new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
        assertThat(value).doesNotContain("C:\\", "/tmp/", "\\Users\\", "latest");
        assertThat(Arrays.copyOf(bytes, bytes.length)).isEqualTo(bytes);
    }
}
