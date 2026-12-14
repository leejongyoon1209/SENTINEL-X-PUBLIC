package io.sentinelx.nexushr.auth.telemetry.v2.application;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContextHolder;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap.*;
import java.time.Clock;
import java.util.UUID;
import org.springframework.stereotype.Component;

@Component
public final class ApplicationTelemetryEmitter {
    static final String ACTION="READ_CURRENT_IDENTITY";static final String RESOURCE="IDENTITY_PROFILE";
    private static final org.slf4j.Logger log=org.slf4j.LoggerFactory.getLogger(ApplicationTelemetryEmitter.class);
    private final ApplicationTelemetryProperties properties;private final ApplicationTelemetryDurabilityService durability;private final Clock clock;
    private final ProducerEvidence evidence;
    public ApplicationTelemetryEmitter(ApplicationTelemetryProperties properties,ApplicationTelemetryDurabilityService durability,Clock clock){
        this(properties,durability,clock,new ProducerEvidence());
    }
    @org.springframework.beans.factory.annotation.Autowired
    public ApplicationTelemetryEmitter(ApplicationTelemetryProperties properties,ApplicationTelemetryDurabilityService durability,
            Clock clock,ProducerEvidence evidence){this.properties=properties;this.durability=durability;this.clock=clock;this.evidence=evidence;}
    public ApplicationTelemetryOperation currentIdentity(){return start(ACTION,RESOURCE);}
    public ApplicationTelemetryOperation localCatalogRead(){return start("READ_LOCAL_CATALOG","SYNTHETIC_CATALOG");}
    private ApplicationTelemetryOperation start(String action,String resource){
        if(!properties.enabled())return new ApplicationTelemetryOperation(this,null,null,Receipt.NONE,action,resource);
        RequestTelemetryContext context=RequestTelemetryContextHolder.current().orElse(null);
        if(context==null)return new ApplicationTelemetryOperation(this,null,null,Receipt.NONE,action,resource);
        UUID operationId=UUID.randomUUID();
        var opportunity=evidence.sourceOpportunity(context,Source.APPLICATION,clock.instant());
        attempt(context,"APPLICATION_START",()->{
            durability.recordStarted(context,operationId,action,resource,clock.instant());
            return null;
        });
        return new ApplicationTelemetryOperation(this,operationId,context,opportunity,action,resource);
    }
    void complete(RequestTelemetryContext context,UUID operationId,String action,String resource,String authorization,String business,String error,
            Receipt opportunity){
        var at=clock.instant();
        var observation=new ApplicationTelemetryObservation(operationId,action,resource,authorization,business,null,error,at);
        UUID eventId=attempt(context,"APPLICATION_EVENT",()->durability.persist(context,observation));
        if(eventId==null)opportunity.incomplete(Outcome.FAILED,at);
        else opportunity.bound(at,eventId);
        attempt(context,"APPLICATION_TERMINAL",()->{durability.recordTerminal(operationId,at,eventId);return null;});
    }
    private static <T>T attempt(RequestTelemetryContext context,String phase,java.util.function.Supplier<T> operation){
        try{return operation.get();}catch(RuntimeException exception){log.error("Dataset v2 {} persistence failed requestId={} failureCategory=TELEMETRY_PERSISTENCE_FAILED",phase,context.requestId());return null;}
    }
}
