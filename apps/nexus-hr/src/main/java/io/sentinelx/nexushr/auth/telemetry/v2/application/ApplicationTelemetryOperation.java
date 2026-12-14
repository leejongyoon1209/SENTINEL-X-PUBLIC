package io.sentinelx.nexushr.auth.telemetry.v2.application;

import java.util.concurrent.atomic.AtomicBoolean;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap.Receipt;

public final class ApplicationTelemetryOperation {
    private final ApplicationTelemetryEmitter emitter;private final java.util.UUID operationId;
    private final io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext context;
    private final AtomicBoolean terminal=new AtomicBoolean();
    private final Receipt opportunity;
    private final String action,resource;
    ApplicationTelemetryOperation(ApplicationTelemetryEmitter emitter,java.util.UUID operationId,
            io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext context,Receipt opportunity,
            String action,String resource){
        this.emitter=emitter;this.operationId=operationId;this.context=context;this.opportunity=opportunity;
        this.action=action;this.resource=resource;
    }
    public void completed(){complete("ALLOWED","COMPLETED",null);}
    public void notFound(){complete("ALLOWED","FAILED","IDENTITY_NOT_FOUND");}
    public void policyDenied(){complete("DENIED","DENIED","IDENTITY_NOT_ELIGIBLE");}
    public void claimsInvalid(){complete("UNKNOWN","FAILED","IDENTITY_CLAIMS_INVALID");}
    public void applicationError(){complete("UNKNOWN","FAILED","APPLICATION_ERROR");}
    private void complete(String authorization,String business,String error){
        if(context!=null&&terminal.compareAndSet(false,true))
            emitter.complete(context,operationId,action,resource,authorization,business,error,opportunity);
    }
}
