package io.sentinelx.collector.telemetry;

import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("sentinel.telemetry-v2.collector")
public record AuthCollectorProperties(boolean enabled, UUID collectionRunId, Path storageRoot,
        String schemaBundleSha256, String collectorRevision, Instant startedAt,
        String sourceKeyVersion, String sourceKeyEpoch,
        String actorKeyVersion, String actorKeyEpoch,
        String accountKeyVersion, String accountKeyEpoch,
        String instanceKeyVersion, String instanceKeyEpoch,
        String authTopic, String httpRequestTopic, String httpResponseTopic,String applicationTopic,String databaseTopic,
        String systemResourceTopic, boolean finalizeEnabled) {
    public AuthCollectorProperties {
        storageRoot = storageRoot == null ? Path.of(".telemetry-v2") : storageRoot;
        authTopic = authTopic == null || authTopic.isBlank() ? "sentinel.telemetry.v2.auth" : authTopic;
        httpRequestTopic = httpRequestTopic == null || httpRequestTopic.isBlank()
                ? "sentinel.telemetry.v2.http-request" : httpRequestTopic;
        httpResponseTopic = httpResponseTopic == null || httpResponseTopic.isBlank()
                ? "sentinel.telemetry.v2.http-response" : httpResponseTopic;
        applicationTopic=applicationTopic==null||applicationTopic.isBlank()?"sentinel.telemetry.v2.application":applicationTopic;
        databaseTopic=databaseTopic==null||databaseTopic.isBlank()?"sentinel.telemetry.v2.database":databaseTopic;
        systemResourceTopic=systemResourceTopic==null||systemResourceTopic.isBlank()?"sentinel.telemetry.v2.system-resource":systemResourceTopic;
        if (!authTopic.equals("sentinel.telemetry.v2.auth"))
            throw new IllegalArgumentException("Dataset v2 AUTH topic is frozen");
        if (!httpRequestTopic.equals("sentinel.telemetry.v2.http-request")
                || !httpResponseTopic.equals("sentinel.telemetry.v2.http-response"))
            throw new IllegalArgumentException("Dataset v2 HTTP topics are frozen");
        if(!applicationTopic.equals("sentinel.telemetry.v2.application"))
            throw new IllegalArgumentException("Dataset v2 APPLICATION topic is frozen");
        if(!databaseTopic.equals("sentinel.telemetry.v2.database"))
            throw new IllegalArgumentException("Dataset v2 DATABASE topic is frozen");
        if(!systemResourceTopic.equals("sentinel.telemetry.v2.system-resource"))
            throw new IllegalArgumentException("Dataset v2 SYSTEM_RESOURCE topic is frozen");
        if (enabled && (collectionRunId == null || startedAt == null))
            throw new IllegalArgumentException("active collection run identity is required");
    }
}
