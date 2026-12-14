package io.sentinelx.nexushr.auth.telemetry.v2.http;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import org.springframework.stereotype.Component;

@Component
final class HttpTelemetryEmitter {
    record Events(java.util.UUID request,java.util.UUID response) {}
    private static final org.slf4j.Logger log=org.slf4j.LoggerFactory.getLogger(HttpTelemetryEmitter.class);
    private final HttpTelemetryDurabilityService durability;
    HttpTelemetryEmitter(HttpTelemetryDurabilityService durability){this.durability=durability;}
    void begin(RequestTelemetryContext context){attempt(context,"HTTP_INGRESS",()->{durability.recordIngress(context);return null;});}
    Events emit(RequestTelemetryContext context,HttpTelemetryObservation observation){
        java.util.UUID requestEventId=attempt(context,"HTTP_REQUEST",()->durability.persistRequest(context,observation));
        java.util.UUID responseEventId=attempt(context,"HTTP_RESPONSE",()->durability.persistResponse(context,observation));
        attempt(context,"HTTP_TERMINAL",()->{durability.recordTerminal(context,observation.completedAt(),requestEventId,responseEventId);return null;});
        return new Events(requestEventId,responseEventId);
    }
    private static <T>T attempt(RequestTelemetryContext context,String source,java.util.function.Supplier<T> operation){
        try{return operation.get();}catch(RuntimeException exception){
            log.error("Dataset v2 {} telemetry persistence failed requestId={} failureType={}",source,context.requestId(),exception.getClass().getSimpleName());
            return null;
        }
    }
}
