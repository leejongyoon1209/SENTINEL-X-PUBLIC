package io.sentinelx.nexushr.auth.telemetry.v2.database;

import java.util.LinkedHashMap;import org.springframework.boot.actuate.info.Info;import org.springframework.boot.actuate.info.InfoContributor;import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;import org.springframework.stereotype.Component;
@Component @ConditionalOnProperty(prefix="nexus.telemetry-v2.database-publication",name="enabled",havingValue="true")
final class DatabaseTelemetryCompletenessInfo implements InfoContributor,io.sentinelx.nexushr.auth.telemetry.v2.evidence.ScopedPublicationStatus{
    public String detailKey(){return "datasetV2DatabasePublication";}
    public java.util.Map<String,Object> forRun(java.util.UUID run){var c=repository.counts(run);
        return io.sentinelx.nexushr.auth.telemetry.v2.evidence.ScopedPublicationStatus.counts(run,c.pending(),c.failed(),c.rejected(),c.published());}
    private final DatabaseTelemetryOutboxRepository repository;private final DatabaseTelemetryProperties properties;
    DatabaseTelemetryCompletenessInfo(DatabaseTelemetryOutboxRepository repository,DatabaseTelemetryProperties properties){this.repository=repository;this.properties=properties;}
    @Override public void contribute(Info.Builder builder){var c=repository.counts(properties.collectionRunId());var e=new LinkedHashMap<String,Object>();e.put("collectionRunId",properties.collectionRunId());e.put("created",c.created());e.put("pending",c.pending());e.put("attempts",c.attempts());e.put("published",c.published());e.put("retries",c.retries());e.put("failed",c.failed());e.put("rejected",c.rejected());builder.withDetail("datasetV2DatabasePublication",e);}
}
