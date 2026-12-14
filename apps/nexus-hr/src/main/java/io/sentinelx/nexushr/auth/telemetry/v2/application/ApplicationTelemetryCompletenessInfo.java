package io.sentinelx.nexushr.auth.telemetry.v2.application;

import java.util.LinkedHashMap;
import org.springframework.boot.actuate.info.Info;
import org.springframework.boot.actuate.info.InfoContributor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(prefix="nexus.telemetry-v2.application-publication",name="enabled",havingValue="true")
final class ApplicationTelemetryCompletenessInfo implements InfoContributor,io.sentinelx.nexushr.auth.telemetry.v2.evidence.ScopedPublicationStatus {
    public String detailKey(){return "datasetV2ApplicationPublication";}
    public java.util.Map<String,Object> forRun(java.util.UUID run){var c=repository.counts(run);
        return io.sentinelx.nexushr.auth.telemetry.v2.evidence.ScopedPublicationStatus.counts(run,c.pending(),c.failed(),c.rejected(),c.published());}
    private final ApplicationTelemetryOutboxRepository repository;private final ApplicationTelemetryProperties properties;
    ApplicationTelemetryCompletenessInfo(ApplicationTelemetryOutboxRepository repository,ApplicationTelemetryProperties properties){this.repository=repository;this.properties=properties;}
    @Override public void contribute(Info.Builder builder){var c=repository.counts(properties.collectionRunId());var evidence=new LinkedHashMap<String,Object>();
        evidence.put("collectionRunId",properties.collectionRunId());evidence.put("created",c.created());evidence.put("pending",c.pending());evidence.put("attempts",c.attempts());evidence.put("published",c.published());evidence.put("retries",c.retries());evidence.put("failed",c.failed());evidence.put("rejected",c.rejected());
        evidence.put("openOperations",c.open());evidence.put("terminalComplete",c.terminalComplete());evidence.put("terminalIncomplete",c.terminalIncomplete());builder.withDetail("datasetV2ApplicationPublication",evidence);}
}
