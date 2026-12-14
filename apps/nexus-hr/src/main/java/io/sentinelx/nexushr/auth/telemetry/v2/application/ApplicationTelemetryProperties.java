package io.sentinelx.nexushr.auth.telemetry.v2.application;

import java.time.Duration;
import java.util.UUID;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("nexus.telemetry-v2.application-publication")
public record ApplicationTelemetryProperties(boolean enabled,UUID collectionRunId,String topic,
        boolean publisherEnabled,Duration publishTimeout,Duration retryDelay,int maxAttempts,int batchSize){
    public static final String TOPIC="sentinel.telemetry.v2.application";
    public ApplicationTelemetryProperties{
        topic=topic==null||topic.isBlank()?TOPIC:topic;
        publishTimeout=publishTimeout==null?Duration.ofSeconds(10):publishTimeout;
        retryDelay=retryDelay==null?Duration.ofSeconds(5):retryDelay;
        maxAttempts=maxAttempts<1?10:maxAttempts;batchSize=batchSize<1?50:batchSize;
        if(!TOPIC.equals(topic))throw new IllegalArgumentException("Dataset v2 APPLICATION topic is frozen");
        if(enabled&&collectionRunId==null)throw new IllegalArgumentException("collection run ID is required when APPLICATION telemetry is enabled");
    }
}
