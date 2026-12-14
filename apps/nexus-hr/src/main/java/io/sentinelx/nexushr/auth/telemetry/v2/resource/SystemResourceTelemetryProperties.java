package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import java.time.Duration;
import java.util.Set;
import java.util.UUID;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("nexus.telemetry-v2.system-resource-publication")
public record SystemResourceTelemetryProperties(
        boolean enabled,
        UUID collectionRunId,
        String topic,
        boolean publisherEnabled,
        Duration sampleInterval,
        String instanceScope,
        String capacityRevision,
        Duration publishTimeout,
        Duration retryDelay,
        int maxAttempts,
        int batchSize) {
    public static final String TOPIC = "sentinel.telemetry.v2.system-resource";
    private static final Set<Duration> CANDIDATES = Set.of(
            Duration.ofSeconds(5), Duration.ofSeconds(10), Duration.ofSeconds(30));

    public SystemResourceTelemetryProperties {
        topic = topic == null || topic.isBlank() ? TOPIC : topic;
        sampleInterval = sampleInterval == null ? Duration.ofSeconds(10) : sampleInterval;
        instanceScope = instanceScope == null ? "" : instanceScope.trim();
        capacityRevision = capacityRevision == null || capacityRevision.isBlank()
                ? "nexus-hr-jvm-process-v1" : capacityRevision.trim();
        publishTimeout = publishTimeout == null ? Duration.ofSeconds(10) : publishTimeout;
        retryDelay = retryDelay == null ? Duration.ofSeconds(5) : retryDelay;
        maxAttempts = maxAttempts < 1 ? 10 : maxAttempts;
        batchSize = batchSize < 1 ? 50 : batchSize;
        if (!TOPIC.equals(topic)) throw new IllegalArgumentException("Dataset v2 SYSTEM_RESOURCE topic is frozen");
        if (!CANDIDATES.contains(sampleInterval))
            throw new IllegalArgumentException("SYSTEM_RESOURCE sample interval must be PT5S, PT10S, or PT30S");
        if (!capacityRevision.matches("[A-Za-z0-9._-]{1,64}"))
            throw new IllegalArgumentException("SYSTEM_RESOURCE capacity revision is malformed");
        if (enabled && collectionRunId == null)
            throw new IllegalArgumentException("collection run ID is required when SYSTEM_RESOURCE telemetry is enabled");
        if (enabled && instanceScope.isBlank())
            throw new IllegalArgumentException("trusted instance scope is required when SYSTEM_RESOURCE telemetry is enabled");
    }
}
