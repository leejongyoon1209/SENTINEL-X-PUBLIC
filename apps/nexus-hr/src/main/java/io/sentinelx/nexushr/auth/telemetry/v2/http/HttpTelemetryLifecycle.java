package io.sentinelx.nexushr.auth.telemetry.v2.http;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap.Outcome;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap.Receipt;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.time.Clock;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.util.pattern.PathPattern;

final class HttpTelemetryLifecycle implements AsyncListener {
    private final RequestTelemetryContext context;private final CountingHttpServletRequest request;
    private final CountingHttpServletResponse response;private final HttpTelemetryEmitter emitter;private final Clock clock;
    private final long startedNanos;private final AtomicBoolean terminal=new AtomicBoolean();
    private final Receipt requestOpportunity,responseOpportunity;
    HttpTelemetryLifecycle(RequestTelemetryContext context,CountingHttpServletRequest request,
            CountingHttpServletResponse response,HttpTelemetryEmitter emitter,Clock clock,long startedNanos,
            Receipt requestOpportunity,Receipt responseOpportunity){
        this.context=context;this.request=request;this.response=response;this.emitter=emitter;
        this.clock=clock;this.startedNanos=startedNanos;this.requestOpportunity=requestOpportunity;
        this.responseOpportunity=responseOpportunity;
    }
    void complete(String state,String category){if(!terminal.compareAndSet(false,true))return;
        String route=routeTemplate(request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE));
        long micros=Math.max(0,TimeUnit.NANOSECONDS.toMicros(System.nanoTime()-startedNanos));
        var at=clock.instant();
        try {
            var ids=emitter.emit(context,new HttpTelemetryObservation(request.getMethod(),route,request.consumedBytes(),request.measurementComplete(),response.getStatus(),response.writtenBytes(),"COMPLETED".equals(state),micros,state,category,at,
                    F2QueryStructure.inspect(request,route)));
            if(ids!=null&&ids.request()!=null)requestOpportunity.bound(at,ids.request());
            if(ids!=null&&ids.response()!=null)responseOpportunity.bound(at,ids.response());
        } finally {
            requestOpportunity.incomplete(Outcome.FAILED,at);
            responseOpportunity.incomplete(Outcome.FAILED,at);
        }
    }
    private static String routeTemplate(Object pattern){
        String candidate=pattern instanceof PathPattern pathPattern?pathPattern.getPatternString():pattern instanceof String value?value:null;
        return candidate!=null&&candidate.matches("^/[A-Za-z0-9_{}./:-]{0,255}$")?candidate:"/_unavailable";
    }
    @Override public void onComplete(AsyncEvent event){complete("COMPLETED",null);}
    @Override public void onTimeout(AsyncEvent event){complete("TIMEOUT","ASYNC_TIMEOUT");}
    @Override public void onError(AsyncEvent event){complete("EXCEPTION","ASYNC_ERROR");}
    @Override public void onStartAsync(AsyncEvent event)throws IOException{event.getAsyncContext().addListener(this);}
}
