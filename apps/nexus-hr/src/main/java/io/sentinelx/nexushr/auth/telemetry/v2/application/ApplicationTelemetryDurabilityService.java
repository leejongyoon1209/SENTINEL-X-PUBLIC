package io.sentinelx.nexushr.auth.telemetry.v2.application;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ApplicationTelemetryDurabilityService {
    private static final org.slf4j.Logger log=org.slf4j.LoggerFactory.getLogger(ApplicationTelemetryDurabilityService.class);
    private final ApplicationTelemetryProperties properties;private final ApplicationTelemetrySourceEventFactory factory;
    private final ApplicationTelemetryOutboxRepository repository;private final Clock clock;
    private final io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence;
    public ApplicationTelemetryDurabilityService(ApplicationTelemetryProperties properties,TelemetryV2Properties privacy,
            ApplicationTelemetrySourceEventFactory factory,ApplicationTelemetryOutboxRepository repository,Clock clock){
        this(properties,privacy,factory,repository,clock,new io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence());}
    @org.springframework.beans.factory.annotation.Autowired
    public ApplicationTelemetryDurabilityService(ApplicationTelemetryProperties properties,TelemetryV2Properties privacy,
            ApplicationTelemetrySourceEventFactory factory,ApplicationTelemetryOutboxRepository repository,Clock clock,
            io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence evidence){
        if(properties.enabled()&&!privacy.enabled())throw new IllegalArgumentException("APPLICATION publication requires the Dataset v2 privacy boundary");
        this.properties=properties;this.factory=factory;this.repository=repository;this.clock=clock;this.evidence=evidence;
        evidence.requireSeparateNormalRun(properties.collectionRunId());}
    @Transactional(propagation=Propagation.REQUIRES_NEW)
    public void recordStarted(RequestTelemetryContext context,UUID operationId,String action,String resource,Instant at){if(properties.enabled())repository.recordStarted(evidence.bindApplicationOperation(context,operationId,properties.collectionRunId()),operationId,context.requestId(),action,resource,at);}
    @Transactional(propagation=Propagation.REQUIRES_NEW)
    public UUID persist(RequestTelemetryContext context,ApplicationTelemetryObservation observation){if(!properties.enabled()||!evidence.allowSource(context))return null;
        UUID run=evidence.runFor(context,properties.collectionRunId());
        try{var event=factory.create(context,observation);
            evidence.contextObservation(context,"APPLICATION","OBSERVATION",event.eventId(),observation.completedAt());
            evidence.localMaterial(run,"APPLICATION",event.payload());
            repository.insert(event.eventId(),run,context.requestId(),event.payload(),clock.instant());return event.eventId();}
        catch(RuntimeException exception){UUID id=UUID.randomUUID();try{evidence.contextObservation(context,"APPLICATION","PERSISTENCE_FAILED",null,null);repository.reject(id,run,context.requestId(),clock.instant(),"INVALID_SOURCE_EVENT");}
            catch(RuntimeException evidenceFailure){log.error("Dataset v2 APPLICATION telemetry evidence unavailable category=INVALID_SOURCE_EVENT");}return null;}}
    @Transactional(propagation=Propagation.REQUIRES_NEW)
    public void recordTerminal(UUID operationId,Instant at,UUID eventId){if(properties.enabled())repository.recordTerminal(evidence.applicationRun(operationId,properties.collectionRunId()),operationId,at,eventId);}
}
