package io.sentinelx.nexushr.auth.telemetry.v2.publication;

import java.util.LinkedHashMap;
import org.springframework.boot.actuate.info.Info;
import org.springframework.boot.actuate.info.InfoContributor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(prefix="nexus.telemetry-v2.auth-publication", name="enabled", havingValue="true")
public class AuthTelemetryCompletenessInfo implements InfoContributor,io.sentinelx.nexushr.auth.telemetry.v2.evidence.ScopedPublicationStatus {
    public String detailKey(){return "datasetV2AuthPublication";}
    public java.util.Map<String,Object> forRun(java.util.UUID run){var c=repository.counts(run);
        return io.sentinelx.nexushr.auth.telemetry.v2.evidence.ScopedPublicationStatus.counts(run,c.pending(),c.failed(),c.rejected(),c.published());}
    private final AuthTelemetryOutboxRepository repository;
    private final AuthTelemetryPublicationProperties properties;
    public AuthTelemetryCompletenessInfo(AuthTelemetryOutboxRepository repository,
            AuthTelemetryPublicationProperties properties) { this.repository=repository; this.properties=properties; }
    @Override public void contribute(Info.Builder builder) {
        var counts = repository.counts();
        var evidence = new LinkedHashMap<String,Object>();
        evidence.put("collectionRunId", properties.collectionRunId());
        evidence.put("created", counts.created()); evidence.put("pending", counts.pending());
        evidence.put("attempts", counts.attempts()); evidence.put("published", counts.published());
        evidence.put("retries", counts.retries()); evidence.put("failed", counts.failed());
        evidence.put("rejected", counts.rejected());
        builder.withDetail("datasetV2AuthPublication", evidence);
    }
}
