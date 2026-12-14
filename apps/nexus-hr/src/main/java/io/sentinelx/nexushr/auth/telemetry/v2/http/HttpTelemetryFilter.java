package io.sentinelx.nexushr.auth.telemetry.v2.http;

import io.sentinelx.nexushr.auth.security.RequestCorrelationFilter;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap.Source;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Clock;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE+10)
public class HttpTelemetryFilter extends OncePerRequestFilter {
    private final HttpTelemetryProperties properties;private final HttpTelemetryEmitter emitter;private final Clock clock;
    private final ProducerEvidence evidence;
    public HttpTelemetryFilter(HttpTelemetryProperties properties,HttpTelemetryEmitter emitter,Clock clock){
        this(properties,emitter,clock,new ProducerEvidence());
    }
    @org.springframework.beans.factory.annotation.Autowired
    public HttpTelemetryFilter(HttpTelemetryProperties properties,HttpTelemetryEmitter emitter,Clock clock,ProducerEvidence evidence){
        this.properties=properties;this.emitter=emitter;this.clock=clock;this.evidence=evidence;
    }
    @Override protected void doFilterInternal(HttpServletRequest raw,HttpServletResponse rawResponse,FilterChain chain)throws ServletException,IOException{
        if(!properties.enabled()){chain.doFilter(raw,rawResponse);return;}
        Object value=raw.getAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE);
        if(!(value instanceof RequestTelemetryContext context)){chain.doFilter(raw,rawResponse);return;}
        var requestOpportunity=evidence.sourceOpportunity(context,Source.HTTP_REQUEST,context.requestStartTime());
        var responseOpportunity=evidence.sourceOpportunity(context,Source.HTTP_RESPONSE,clock.instant());
        emitter.begin(context);
        CountingHttpServletRequest request=new CountingHttpServletRequest(raw);CountingHttpServletResponse response=new CountingHttpServletResponse(rawResponse);request.response(response);
        HttpTelemetryLifecycle lifecycle=new HttpTelemetryLifecycle(context,request,response,emitter,clock,System.nanoTime(),
                requestOpportunity,responseOpportunity);
        try{chain.doFilter(request,response);if(request.isAsyncStarted())request.getAsyncContext().addListener(lifecycle);else lifecycle.complete("COMPLETED",null);}
        catch(IOException exception){lifecycle.complete("ABORTED","IO_FAILURE");throw exception;}
        catch(ServletException|RuntimeException exception){lifecycle.complete("EXCEPTION","APPLICATION_EXCEPTION");throw exception;}
    }
    @Override protected boolean shouldNotFilterAsyncDispatch(){return true;}
    @Override protected boolean shouldNotFilterErrorDispatch(){return true;}
}
