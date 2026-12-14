package io.sentinelx.collector.telemetry;

import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public record CollectionRunSpec(
        UUID runId,
        String schemaBundleSha256,
        String collectorRevision,
        Instant startedAt,
        Set<String> sourceTopics,
        Map<String, KeyEpoch> pseudonymEpochs) {

    public static final Set<String> REQUIRED_TOPICS = Set.of(
            "sentinel.telemetry.v2.auth",
            "sentinel.telemetry.v2.http-request",
            "sentinel.telemetry.v2.http-response",
            "sentinel.telemetry.v2.application",
            "sentinel.telemetry.v2.database",
            "sentinel.telemetry.v2.system-resource");
    public static final Set<String> PURPOSES = Set.of("source", "actor", "account", "instance");

    public CollectionRunSpec {
        sourceTopics = Set.copyOf(sourceTopics);
        pseudonymEpochs = Map.copyOf(pseudonymEpochs);
        if (!sourceTopics.equals(REQUIRED_TOPICS)) throw new IllegalArgumentException("source topic set mismatch");
        if (schemaBundleSha256 == null || !schemaBundleSha256.matches("^[0-9a-f]{64}$"))
            throw new IllegalArgumentException("schema bundle SHA-256 is invalid");
        if (collectorRevision == null || collectorRevision.isBlank()) throw new IllegalArgumentException("collector revision is required");
        if (!pseudonymEpochs.keySet().equals(PURPOSES)) throw new IllegalArgumentException("all pseudonym purposes are required");
    }

    public record KeyEpoch(String keyVersion, String keyEpoch) {
        public KeyEpoch {
            if (keyVersion == null || !keyVersion.matches("^[A-Za-z0-9._-]{1,32}$"))
                throw new IllegalArgumentException("invalid key version");
            if (keyEpoch == null || !keyEpoch.matches("^[A-Za-z0-9._-]{1,64}$"))
                throw new IllegalArgumentException("invalid key epoch");
        }
    }
}
