package io.sentinelx.nexushr.auth.telemetry.v2.database;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap;
import java.time.Clock;
import java.time.Instant;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class DatabaseTelemetryDurabilityService {
    private static final org.slf4j.Logger log=org.slf4j.LoggerFactory.getLogger(DatabaseTelemetryDurabilityService.class);
    private final DatabaseTelemetryProperties properties;private final DatabaseTelemetrySourceEventFactory factory;private final DatabaseTelemetryOutboxRepository repository;private final Clock clock;
    private final io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence;
    public DatabaseTelemetryDurabilityService(DatabaseTelemetryProperties properties,TelemetryV2Properties privacy,DatabaseTelemetrySourceEventFactory factory,DatabaseTelemetryOutboxRepository repository,Clock clock){this(properties,privacy,factory,repository,clock,new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence());}
    @org.springframework.beans.factory.annotation.Autowired
    public DatabaseTelemetryDurabilityService(DatabaseTelemetryProperties properties,TelemetryV2Properties privacy,DatabaseTelemetrySourceEventFactory factory,DatabaseTelemetryOutboxRepository repository,Clock clock,io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence){if(properties.enabled()&&!privacy.enabled())throw new IllegalArgumentException("DATABASE publication requires the Dataset v2 privacy boundary");this.properties=properties;this.factory=factory;this.repository=repository;this.clock=clock;this.evidence=evidence;evidence.requireSeparateNormalRun(properties.collectionRunId());}
    SourceOpportunityTap.Receipt startOpportunity(RequestTelemetryContext context,Instant at){
        return evidence.sourceOpportunity(context,SourceOpportunityTap.Source.DATABASE,at);
    }
    @Transactional(propagation=Propagation.REQUIRES_NEW)
    public boolean persist(RequestTelemetryContext context,DatabaseTelemetryObservation observation){if(!properties.enabled()||!evidence.allowSource(context))return false;String key=context==null?observation.eventId().toString():context.requestId();
        var run=evidence.runFor(context,properties.collectionRunId());
        try{String payload=factory.create(context,observation);evidence.contextObservation(context,"DATABASE","OBSERVATION",observation.eventId(),observation.eventTime());evidence.localMaterial(run,"DATABASE",payload);repository.insert(observation.eventId(),run,key,payload,clock.instant());return true;}
        catch(RuntimeException exception){try{evidence.contextObservation(context,"DATABASE","PERSISTENCE_FAILED",null,null);repository.reject(observation.eventId(),run,key,clock.instant(),"INVALID_SOURCE_EVENT");}catch(RuntimeException evidenceFailure){log.error("Dataset v2 DATABASE telemetry evidence unavailable eventId={} failureCategory=INVALID_SOURCE_EVENT",observation.eventId());}return false;}}
}
