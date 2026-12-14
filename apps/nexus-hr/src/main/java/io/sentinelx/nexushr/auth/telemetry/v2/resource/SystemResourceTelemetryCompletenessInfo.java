package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import java.util.LinkedHashMap;
import org.springframework.boot.actuate.info.Info;
import org.springframework.boot.actuate.info.InfoContributor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(prefix = "nexus.telemetry-v2.system-resource-publication", name = "enabled", havingValue = "true")
final class SystemResourceTelemetryCompletenessInfo implements InfoContributor,io.sentinelx.nexushr.auth.telemetry.v2.evidence.ScopedPublicationStatus {
    public String detailKey(){return "datasetV2SystemResourcePublication";}
    public java.util.Map<String,Object> forRun(java.util.UUID run){var c=repository.counts(run);
        return io.sentinelx.nexushr.auth.telemetry.v2.evidence.ScopedPublicationStatus.counts(run,c.pending(),c.failed(),c.rejected(),c.published());}
    private final SystemResourceTelemetryOutboxRepository repository;
    private final SystemResourceTelemetryProperties properties;
    private final SystemResourceSamplerEvidence evidence;
    SystemResourceTelemetryCompletenessInfo(SystemResourceTelemetryOutboxRepository repository,
            SystemResourceTelemetryProperties properties, SystemResourceSamplerEvidence evidence) {
        this.repository = repository; this.properties = properties; this.evidence = evidence;
    }
    @Override public void contribute(Info.Builder builder) {
        var counts = repository.counts(properties.collectionRunId());
        var sampler = evidence.snapshot();
        var detail = new LinkedHashMap<String, Object>();
        detail.put("collectionRunId", properties.collectionRunId());
        detail.put("samplerEnabled", properties.enabled());
        detail.put("sampleIntervalSeconds", properties.sampleInterval().toSeconds());
        detail.put("sampleAttempts", sampler.sampleAttempts());
        detail.put("successfulObservations", sampler.successfulObservations());
        detail.put("partialObservations", sampler.partialObservations());
        detail.put("failedObservations", sampler.failedObservations());
        detail.put("overlapPrevented", sampler.overlapPrevented());
        detail.put("persistenceFailures", sampler.persistenceFailures());
        detail.put("created", counts.created()); detail.put("pending", counts.pending());
        detail.put("publicationAttempts", counts.attempts()); detail.put("published", counts.published());
        detail.put("retries", counts.retries()); detail.put("failed", counts.failed());
        detail.put("rejected", counts.rejected());
        builder.withDetail("datasetV2SystemResourcePublication", detail);
    }
}
