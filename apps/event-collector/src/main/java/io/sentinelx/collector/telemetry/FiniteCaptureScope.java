package io.sentinelx.collector.telemetry;

import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.apache.kafka.common.TopicPartition;
import tools.jackson.databind.ObjectMapper;

/** Private capture input v1, not P2, a Dataset window or a permission. */
public record FiniteCaptureScope(String version,String origin,String runId,String tenantId,
        String fixtureSha256,String schemaBundleSha256,String revision,String bootstrapServers,String clusterId,
        List<Range> ranges,Map<String,CollectionRunSpec.KeyEpoch> epochs,String workspace,
        String validFrom,String validUntil,long durationMillis,long maxRecords,long maxBytes,
        int maxRecordBytes,int pollMillis,int closeMillis,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        ServiceBinding service) {
    public static final String VERSION="f1-finite-noncommitting-capture-v1";
    public static final String SERVICE_VERSION="f1-finite-noncommitting-service-capture-v1";
    public record ServiceBinding(String serviceId,String instanceId,String capacityRevision) {
        public ServiceBinding {
            if(serviceId==null || !serviceId.matches("[A-Za-z0-9._-]{1,80}")
                    || instanceId==null || !instanceId.matches("[0-9a-f]{64}")
                    || capacityRevision==null || !capacityRevision.matches("[A-Za-z0-9._-]{1,64}"))
                throw new IllegalArgumentException("CAPTURE_SERVICE_BINDING");
        }
    }
    /** Binary/source-compatible TENANT constructor; serialized v1 scope bytes unchanged. */
    public FiniteCaptureScope(String version,String origin,String runId,String tenantId,
            String fixtureSha256,String schemaBundleSha256,String revision,String bootstrapServers,String clusterId,
            List<Range> ranges,Map<String,CollectionRunSpec.KeyEpoch> epochs,String workspace,
            String validFrom,String validUntil,long durationMillis,long maxRecords,long maxBytes,
            int maxRecordBytes,int pollMillis,int closeMillis) {
        this(version,origin,runId,tenantId,fixtureSha256,schemaBundleSha256,revision,bootstrapServers,clusterId,
                ranges,epochs,workspace,validFrom,validUntil,durationMillis,maxRecords,maxBytes,
                maxRecordBytes,pollMillis,closeMillis,null);
    }
    public record Range(String topic,int partition,String topicId,long start,long endExclusive) {
        public Range {
            if(!CollectionRunSpec.REQUIRED_TOPICS.contains(topic) || partition<0 || topicId==null
                    || !topicId.matches("[A-Za-z0-9_-]{22}") || start<0 || endExclusive<start)
                throw new IllegalArgumentException("CAPTURE_RANGE_INVALID");
        }
        TopicPartition key() {return new TopicPartition(topic,partition);}
    }
    public FiniteCaptureScope {
        if(!(VERSION.equals(version) && service==null || SERVICE_VERSION.equals(version) && service!=null)
                || !("SYNTHETIC".equals(origin)||"OBSERVED_SYSTEM_TELEMETRY".equals(origin)))
            throw new IllegalArgumentException("CAPTURE_VERSION_OR_ORIGIN");
        if(!UUID.fromString(runId).toString().equals(runId) || !UUID.fromString(tenantId).toString().equals(tenantId)
                || !fixtureSha256.matches("[0-9a-f]{64}") || !schemaBundleSha256.matches("[0-9a-f]{64}")
                || revision==null || !revision.matches("[A-Za-z0-9._-]{1,80}")
                || !bootstrapServers.matches("[A-Za-z0-9.-]{1,200}:[0-9]{1,5}")
                || clusterId==null || !clusterId.matches("[A-Za-z0-9_-]{1,80}"))
            throw new IllegalArgumentException("CAPTURE_SCOPE_INVALID");
        ranges=List.copyOf(ranges);epochs=Map.copyOf(epochs);
        if(service!=null && ranges.stream().anyMatch(r->!r.topic().equals("sentinel.telemetry.v2.system-resource")))
            throw new IllegalArgumentException("CAPTURE_SERVICE_SOURCE");
        if(ranges.isEmpty() || ranges.size()>16 || ranges.stream().map(Range::key).distinct().count()!=ranges.size()
                || !epochs.keySet().equals(CollectionRunSpec.PURPOSES)
                || durationMillis<1 || durationMillis>300_000 || maxRecords<1 || maxRecords>32
                || maxBytes<1 || maxBytes>1024*1024 || maxRecordBytes<1 || maxRecordBytes>65536
                || maxRecordBytes>maxBytes || pollMillis<1 || pollMillis>1000 || closeMillis<1 || closeMillis>5000
                || !Instant.parse(validUntil).isAfter(Instant.parse(validFrom))
                || !Path.of(workspace).isAbsolute() || !Path.of(workspace).normalize().toString().equals(workspace))
            throw new IllegalArgumentException("CAPTURE_BUDGET_OR_BINDING");
    }
    void requireRecordAuthority(SourceObservation record) {
        if(service==null) {
            if(!tenantId.equals(record.correlation().path("tenant_id").asText()))
                throw new CollectionIntegrityException("CAPTURE_TENANT_BINDING");
            return;
        }
        var c=record.correlation();
        if(!record.schema().topic().equals("sentinel.telemetry.v2.system-resource")
                || !c.path("tenant_id").isNull() || !service.serviceId().equals(c.path("service_id").asText())
                || !service.instanceId().equals(c.path("instance_id").asText()))
            throw new CollectionIntegrityException("CAPTURE_SERVICE_BINDING");
        for(String field:List.of("request_id","trace_id","actor_id","account_key","session_id","source_id","operation_id"))
            if(!c.path(field).isNull())throw new CollectionIntegrityException("CAPTURE_SERVICE_TENANT_CONTEXT");
        var epoch=record.pseudonymContexts().path("instance");
        var expected=epochs.get("instance");
        if(!expected.keyVersion().equals(epoch.path("key_version").asText())
                || !expected.keyEpoch().equals(epoch.path("key_epoch").asText()))
            throw new CollectionIntegrityException("CAPTURE_SERVICE_EPOCH");
        if(!service.capacityRevision().equals(record.payload().path("capacity_revision").asText()))
            throw new CollectionIntegrityException("CAPTURE_SERVICE_CAPACITY");
        // SourceObservationValidator has already checked all original source fields;
        // canonicalization below enforces the original INSTANCE epoch against this signed scope.
    }
    public String digest() {return CanonicalJson.sha256(new ObjectMapper().valueToTree(this));}
    static ObjectMapper mapper() {
        return tools.jackson.databind.json.JsonMapper.builder()
                .enable(tools.jackson.core.StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                .enable(tools.jackson.databind.DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                .enable(tools.jackson.databind.DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES).build();
    }
    public CollectionRunSpec spec(Instant actualCaptureStart) {
        return new CollectionRunSpec(UUID.fromString(runId),schemaBundleSha256,revision,actualCaptureStart,
                CollectionRunSpec.REQUIRED_TOPICS,epochs);
    }
    CollectorDeliveryLedger.Scope rootScope() {
        var intervals=new java.util.HashMap<CollectorDeliveryLedger.Partition,CollectorDeliveryLedger.Interval>();
        for(var r:ranges)intervals.put(new CollectorDeliveryLedger.Partition(r.topic,r.partition),
                new CollectorDeliveryLedger.Interval(r.start,r.endExclusive));
        return new CollectorDeliveryLedger.Scope(UUID.fromString(runId),UUID.fromString(tenantId),schemaBundleSha256,digest(),intervals);
    }
    @Override public String toString() {return "FiniteCaptureScope[RESTRICTED]";}
}
