package io.sentinelx.nexushr.auth.telemetry.v2.database;

import io.sentinelx.nexushr.auth.telemetry.v2.PseudonymIdentifier;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoUnit;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Component
final class DatabaseTelemetrySourceEventFactory {
    private static final java.time.format.DateTimeFormatter UTC=new DateTimeFormatterBuilder().appendInstant(6).toFormatter();
    private final ObjectMapper mapper;private final TelemetryV2Properties keys;
    DatabaseTelemetrySourceEventFactory(ObjectMapper mapper,TelemetryV2Properties keys){this.mapper=mapper;this.keys=keys;}
    String create(RequestTelemetryContext context,DatabaseTelemetryObservation o){
        RequestTelemetryContext.Snapshot s=context==null?null:(context.d1Selected()?context.researchSnapshot():context.snapshot());if(s!=null){verify(s.sourceId(),keys.source());verify(s.accountKey(),keys.account());verify(s.actorId(),keys.actor());}
        ObjectNode root=mapper.createObjectNode();root.put("source_schema_name","sentinel.telemetry.source.database");root.put("source_schema_version","2.0.0");root.put("telemetry_source","DATABASE");
        root.put("event_id",o.eventId().toString());root.put("event_time",UTC.format(o.eventTime().truncatedTo(ChronoUnit.MICROS)));root.put("capture_point","JDBC_EXECUTION");root.put("availability","OBSERVED");
        ObjectNode c=root.putObject("correlation");nullable(c,"request_id",s==null?null:s.requestId());nullable(c,"trace_id",s==null?null:s.traceId());nullable(c,"tenant_id",s==null?null:s.tenantId());nullable(c,"actor_id",s==null?null:value(s.actorId()));nullable(c,"account_key",s==null?null:value(s.accountKey()));nullable(c,"session_id",s==null?null:s.sessionId());nullable(c,"source_id",s==null?null:value(s.sourceId()));nullable(c,"service_id",s==null?"nexus-hr":s.serviceId());nullable(c,"operation_id",o.operationId());c.putNull("instance_id");
        ObjectNode pc=root.putObject("pseudonym_contexts");pseudonym(pc,"source",s==null?null:s.sourceId());pseudonym(pc,"actor",s==null?null:s.actorId());pseudonym(pc,"account",s==null?null:s.accountKey());pc.putNull("instance");
        ObjectNode p=root.putObject("payload");p.put("operation",o.normalized().operation());p.put("normalization_status",o.normalized().status());nullable(p,"normalizer_version",o.normalized().version());nullable(p,"query_fingerprint",o.normalized().fingerprint());p.putNull("resource_class");p.put("db_outcome",o.outcome());nullable(p,"error_category",o.errorCategory());p.put("latency_micros",o.latencyMicros());nullable(p,"rows_affected",o.rowsAffected());nullable(p,"rows_returned",o.rowsReturned());p.put("transaction_outcome","NOT_OBSERVED");
        return mapper.writeValueAsString(root);
    }
    private static void verify(PseudonymIdentifier id,TelemetryV2Properties.DomainKey expected){if(id!=null&&(!id.keyVersion().equals(expected.version())||!id.keyEpoch().equals(expected.epoch())))throw new IllegalStateException("pseudonym epoch mismatch");}
    private static String value(PseudonymIdentifier id){return id==null?null:id.value();}
    private static void pseudonym(ObjectNode parent,String name,PseudonymIdentifier id){if(id==null){parent.putNull(name);return;}ObjectNode n=parent.putObject(name);n.put("key_version",id.keyVersion());n.put("key_epoch",id.keyEpoch());}
    private static void nullable(ObjectNode node,String name,Object value){if(value==null)node.putNull(name);else if(value instanceof Number number)node.put(name,number.longValue());else node.put(name,value.toString());}
}
