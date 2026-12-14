package io.sentinelx.nexushr.auth.telemetry.v2.publication;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap.Receipt;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/** Fail-open application boundary around independently committed terminal/attempt evidence. */
@Component
public class AuthTelemetryEmitter {
    private static final Logger log=LoggerFactory.getLogger(AuthTelemetryEmitter.class);
    private final AuthTelemetryDurabilityService durability;
    public AuthTelemetryEmitter(AuthTelemetryDurabilityService durability){this.durability=durability;}
    public void independently(RequestTelemetryContext context,AuthTelemetryObservation observation){
        var receipt=durability.opportunity(context);
        try{
            if(receipt==null||receipt==Receipt.NONE)durability.independently(context,observation);
            else durability.independently(context,observation,receipt);
        }
        catch(RuntimeException exception){
            log.error("Dataset v2 AUTH independent persistence unavailable eventType={} failureType={}",
                    observation.eventType(),exception.getClass().getSimpleName());
        }
        finally{durability.unavailable(receipt);}
    }
    public void atomically(RequestTelemetryContext context,AuthTelemetryObservation observation){
        var receipt=durability.opportunity(context);
        try{
            if(receipt==null||receipt==Receipt.NONE)durability.atomically(context,observation);
            else durability.atomically(context,observation,receipt);
        }finally{durability.unavailable(receipt);}
    }
}
