package io.sentinelx.nexushr.auth.telemetry.v2.publication;

import java.time.Duration;
import java.util.UUID;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("nexus.telemetry-v2.auth-publication")
public record AuthTelemetryPublicationProperties(
        boolean enabled, UUID collectionRunId, String topic, boolean publisherEnabled,
        Duration publishTimeout, Duration retryDelay, int maxAttempts, int batchSize) {
    public AuthTelemetryPublicationProperties {
        topic = topic == null || topic.isBlank() ? "sentinel.telemetry.v2.auth" : topic;
        publishTimeout = publishTimeout == null ? Duration.ofSeconds(10) : publishTimeout;
        retryDelay = retryDelay == null ? Duration.ofSeconds(5) : retryDelay;
        maxAttempts = maxAttempts < 1 ? 10 : maxAttempts;
        batchSize = batchSize < 1 ? 50 : batchSize;
        if (!topic.equals("sentinel.telemetry.v2.auth"))
            throw new IllegalArgumentException("Dataset v2 AUTH topic is frozen");
        if (enabled && collectionRunId == null)
            throw new IllegalArgumentException("collection run ID is required when AUTH telemetry is enabled");
    }
}
