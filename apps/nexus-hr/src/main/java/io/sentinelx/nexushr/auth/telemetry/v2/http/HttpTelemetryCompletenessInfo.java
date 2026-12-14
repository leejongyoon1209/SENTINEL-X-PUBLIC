package io.sentinelx.nexushr.auth.telemetry.v2.http;

import java.util.LinkedHashMap;
import org.springframework.boot.actuate.info.Info;
import org.springframework.boot.actuate.info.InfoContributor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(prefix="nexus.telemetry-v2.http-publication",name="enabled",havingValue="true")
class HttpTelemetryCompletenessInfo implements InfoContributor,io.sentinelx.nexushr.auth.telemetry.v2.evidence.ScopedPublicationStatus{
    public String detailKey(){return "datasetV2HttpPublication";}
    public java.util.Map<String,Object> forRun(java.util.UUID run){var c=repository.counts(run);
        return io.sentinelx.nexushr.auth.telemetry.v2.evidence.ScopedPublicationStatus.counts(run,c.pending(),c.failed(),c.rejected(),c.published());}
    private final HttpTelemetryOutboxRepository repository;private final HttpTelemetryProperties properties;
    HttpTelemetryCompletenessInfo(HttpTelemetryOutboxRepository repository,HttpTelemetryProperties properties){this.repository=repository;this.properties=properties;}
    @Override public void contribute(Info.Builder builder){var c=repository.counts();var linkage=repository.linkageCounts();var lifecycle=repository.lifecycleCounts(properties.collectionRunId());var e=new LinkedHashMap<String,Object>();
        e.put("collectionRunId",properties.collectionRunId());e.put("created",c.created());e.put("pending",c.pending());e.put("attempts",c.attempts());e.put("published",c.published());e.put("retries",c.retries());e.put("failed",c.failed());e.put("rejected",c.rejected());
        e.put("pairedRequestResponse",linkage.paired());e.put("requestWithoutResponse",linkage.requestOnly());e.put("responseWithoutRequest",linkage.responseOnly());
        e.put("openIngress",lifecycle.open());e.put("terminalComplete",lifecycle.terminalComplete());e.put("terminalIncomplete",lifecycle.terminalIncomplete());builder.withDetail("datasetV2HttpPublication",e);}
}
