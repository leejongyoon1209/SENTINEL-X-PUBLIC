package io.sentinelx.collector.telemetry;

import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

final class TelemetryTestSupport {
    static final ObjectMapper MAPPER = new ObjectMapper();
    static final UUID RUN_ID = UUID.fromString("90000000-0000-4000-8000-000000000001");
    static final Instant INGEST = Instant.parse("2026-09-01T10:00:01.123456Z");

    private TelemetryTestSupport() {}

    static byte[] fixture(String name) {
        try (InputStream stream = TelemetryTestSupport.class.getResourceAsStream("/" + name)) {
            if (stream == null) throw new IllegalArgumentException("missing fixture " + name);
            return stream.readAllBytes();
        } catch (IOException exception) {
            throw new IllegalStateException(exception);
        }
    }

    static ObjectNode fixtureNode(String name) {
        try { return (ObjectNode) MAPPER.readTree(fixture(name)); }
        catch (RuntimeException exception) { throw new IllegalStateException(exception); }
    }

    static CollectionRunSpec spec() {
        return new CollectionRunSpec(RUN_ID, "a".repeat(64), "test-revision",
                Instant.parse("2026-09-01T09:59:00Z"), CollectionRunSpec.REQUIRED_TOPICS,
                Map.of(
                        "source", new CollectionRunSpec.KeyEpoch("source-v2", "run-epoch-001"),
                        "actor", new CollectionRunSpec.KeyEpoch("actor-v2", "run-epoch-001"),
                        "account", new CollectionRunSpec.KeyEpoch("account-v2", "run-epoch-001"),
                        "instance", new CollectionRunSpec.KeyEpoch("instance-v2", "run-epoch-001")));
    }

    static CanonicalTelemetryEvent canonical(String fixture) {
        return new TelemetryCanonicalizer(MAPPER, java.time.Clock.systemUTC())
                .canonicalizeAt(fixture(fixture), RUN_ID, TransportMetadata.replay(), INGEST);
    }
}
