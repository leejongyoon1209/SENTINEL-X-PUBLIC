package io.sentinelx.nexushr.auth.telemetry.v2.http;

import java.time.Duration;
import java.util.UUID;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("nexus.telemetry-v2.http-publication")
public record HttpTelemetryProperties(boolean enabled, UUID collectionRunId,
        boolean publisherEnabled, Duration publishTimeout, Duration retryDelay,
        int maxAttempts, int batchSize) {
    public static final String REQUEST_TOPIC = "sentinel.telemetry.v2.http-request";
    public static final String RESPONSE_TOPIC = "sentinel.telemetry.v2.http-response";
    public HttpTelemetryProperties {
        publishTimeout = publishTimeout == null ? Duration.ofSeconds(10) : publishTimeout;
        retryDelay = retryDelay == null ? Duration.ofSeconds(5) : retryDelay;
        maxAttempts = maxAttempts < 1 ? 10 : maxAttempts;
        batchSize = batchSize < 1 ? 50 : batchSize;
        if (enabled && collectionRunId == null)
            throw new IllegalArgumentException("collection run ID is required when HTTP telemetry is enabled");
    }
}
