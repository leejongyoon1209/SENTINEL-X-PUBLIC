package io.sentinelx.nexushr.auth.telemetry.v2.application;

import io.sentinelx.nexushr.auth.telemetry.v2.PseudonymIdentifier;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Component
final class ApplicationTelemetrySourceEventFactory {
    private static final java.time.format.DateTimeFormatter UTC=new DateTimeFormatterBuilder().appendInstant(6).toFormatter();
    private final ObjectMapper mapper;private final TelemetryV2Properties keys;
    ApplicationTelemetrySourceEventFactory(ObjectMapper mapper,TelemetryV2Properties keys){this.mapper=mapper;this.keys=keys;}
    CreatedEvent create(RequestTelemetryContext context,ApplicationTelemetryObservation observation){
        if(context==null)throw new IllegalArgumentException("trusted request telemetry context is required");
        var snapshot=context.d1Selected()?context.researchSnapshot():context.snapshot();verifyEpoch(snapshot.sourceId(),keys.source(),"source");verifyEpoch(snapshot.accountKey(),keys.account(),"account");verifyEpoch(snapshot.actorId(),keys.actor(),"actor");
        UUID eventId=UUID.randomUUID();ObjectNode root=mapper.createObjectNode();
        root.put("source_schema_name","sentinel.telemetry.source.application");root.put("source_schema_version","2.0.0");root.put("telemetry_source","APPLICATION");
        root.put("event_id",eventId.toString());root.put("event_time",UTC.format(observation.completedAt().truncatedTo(ChronoUnit.MICROS)));
        root.put("capture_point","APPLICATION_SERVICE");root.put("availability","OBSERVED");
        ObjectNode correlation=root.putObject("correlation");nullable(correlation,"request_id",snapshot.requestId());nullable(correlation,"trace_id",snapshot.traceId());
        nullable(correlation,"tenant_id",snapshot.tenantId());nullable(correlation,"actor_id",value(snapshot.actorId()));nullable(correlation,"account_key",value(snapshot.accountKey()));
        nullable(correlation,"session_id",snapshot.sessionId());nullable(correlation,"source_id",value(snapshot.sourceId()));nullable(correlation,"service_id",snapshot.serviceId());
        nullable(correlation,"operation_id",observation.operationId());correlation.putNull("instance_id");
        ObjectNode contexts=root.putObject("pseudonym_contexts");pseudonymContext(contexts,"source",snapshot.sourceId());pseudonymContext(contexts,"actor",snapshot.actorId());
        pseudonymContext(contexts,"account",snapshot.accountKey());contexts.putNull("instance");
        ObjectNode payload=root.putObject("payload");payload.put("action",observation.action());payload.put("resource_class",observation.resourceClass());
        payload.put("authorization_outcome",observation.authorizationOutcome());payload.put("business_outcome",observation.businessOutcome());
        if(observation.recordCount()==null)payload.putNull("record_count");else payload.put("record_count",observation.recordCount());
        nullable(payload,"error_category",observation.errorCategory());
        try{return new CreatedEvent(eventId,mapper.writeValueAsString(root));}catch(RuntimeException exception){throw new IllegalStateException("APPLICATION telemetry serialization failed",exception);}
    }
    private static void verifyEpoch(PseudonymIdentifier id,TelemetryV2Properties.DomainKey expected,String domain){if(id!=null&&(!id.keyVersion().equals(expected.version())||!id.keyEpoch().equals(expected.epoch())))throw new IllegalStateException("pseudonym epoch mismatch: "+domain);}
    private static String value(PseudonymIdentifier id){return id==null?null:id.value();}
    private static void pseudonymContext(ObjectNode parent,String name,PseudonymIdentifier id){if(id==null){parent.putNull(name);return;}ObjectNode node=parent.putObject(name);node.put("key_version",id.keyVersion());node.put("key_epoch",id.keyEpoch());}
    private static void nullable(ObjectNode node,String name,Object value){if(value==null)node.putNull(name);else node.put(name,value.toString());}
    record CreatedEvent(UUID eventId,String payload){}
}
