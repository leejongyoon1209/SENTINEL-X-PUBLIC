package io.sentinelx.nexushr.auth.telemetry.v2.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import io.sentinelx.nexushr.auth.security.RequestCorrelationFilter;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestIdOrigin;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContextHolder;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockAsyncContext;
import org.springframework.web.servlet.HandlerMapping;
import jakarta.servlet.ServletException;

class HttpTelemetryFilterTests {
    private final HttpTelemetryEmitter emitter=mock(HttpTelemetryEmitter.class);
    private final HttpTelemetryFilter filter=new HttpTelemetryFilter(
            new HttpTelemetryProperties(true,UUID.randomUUID(),false,null,null,3,10),emitter,
            Clock.fixed(Instant.parse("2026-10-04T00:00:01Z"),ZoneOffset.UTC));

    @Test void countsConsumedAndWrittenBytesWithoutRetainingBodiesOrRawPath() throws Exception {
        MockHttpServletRequest request=request("POST","/private/raw-account-123?password=secret");
        request.setContent("raw-secret-body".getBytes(StandardCharsets.UTF_8));
        MockHttpServletResponse response=new MockHttpServletResponse();
        filter.doFilter(request,response,(req,res)->{
            req.getInputStream().readAllBytes();
            req.setAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE,"/api/v1/auth/{action}");
            res.getOutputStream().write("safe-response".getBytes(StandardCharsets.UTF_8));
        });
        ArgumentCaptor<HttpTelemetryObservation> captured=ArgumentCaptor.forClass(HttpTelemetryObservation.class);
        verify(emitter).emit(org.mockito.ArgumentMatchers.any(),captured.capture());
        var observation=captured.getValue();
        assertThat(observation.routeTemplate()).isEqualTo("/api/v1/auth/{action}");
        assertThat(observation.requestBytes()).isEqualTo(15);
        assertThat(observation.responseBytes()).isEqualTo(13);
        assertThat(observation.requestMeasurementComplete()).isTrue();
        assertThat(observation.toString()).doesNotContain("raw-account-123","password","raw-secret-body","safe-response");
    }

    @Test void localF2RouteCarriesQueryShapeThroughRealFilterLifecycle() throws Exception {
        MockHttpServletRequest request=request("GET","/api/v1/lab/f2/records");
        request.setQueryString("kind=policy&page=2");
        filter.doFilter(request,new MockHttpServletResponse(),(req,res)->
                req.setAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE,"/api/v1/lab/f2/records"));
        ArgumentCaptor<HttpTelemetryObservation> captured=ArgumentCaptor.forClass(HttpTelemetryObservation.class);
        verify(emitter).emit(org.mockito.ArgumentMatchers.any(),captured.capture());
        assertThat(captured.getValue().parameterStructure().state()).isEqualTo("OBSERVED");
        assertThat(captured.getValue().parameterStructure().summary().count()).isEqualTo(2);
        assertThat(captured.getValue().toString()).doesNotContain("policy","kind","page");
    }

    @Test void unmatchedRouteUsesControlledCategoryAndEmitsOnce() throws Exception {
        MockHttpServletRequest request=request("GET","/raw/enumeration/secret-id");
        MockHttpServletResponse response=new MockHttpServletResponse();response.setStatus(404);
        filter.doFilter(request,response,(req,res)->{});
        ArgumentCaptor<HttpTelemetryObservation> captured=ArgumentCaptor.forClass(HttpTelemetryObservation.class);
        verify(emitter).emit(org.mockito.ArgumentMatchers.any(),captured.capture());
        assertThat(captured.getValue().routeTemplate()).isEqualTo("/_unavailable");
        assertThat(captured.getValue().statusCode()).isEqualTo(404);
    }

    @Test void asyncCompletionOnAnotherThreadEmitsOneTerminalObservation() throws Exception {
        MockHttpServletRequest request=request("GET","/async/raw-id");request.setAsyncSupported(true);
        MockHttpServletResponse response=new MockHttpServletResponse();
        filter.doFilter(request,response,(req,res)->{
            req.setAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE,"/async/{id}");
            req.startAsync();
        });
        Thread worker=new Thread(()->request.getAsyncContext().complete());worker.start();worker.join();
        verify(emitter,timeout(1000).times(1)).emit(org.mockito.ArgumentMatchers.any(),org.mockito.ArgumentMatchers.any());
    }

    @Test void asyncErrorOnWorkerThreadWinsOverLaterCompleteAndPreservesIncompleteEvidence() throws Exception {
        assertAsyncTerminal("EXCEPTION","ASYNC_ERROR",true);
    }

    @Test void asyncTimeoutOnWorkerThreadWinsOverLaterCompleteAndPreservesIncompleteEvidence() throws Exception {
        assertAsyncTerminal("TIMEOUT","ASYNC_TIMEOUT",false);
    }

    @Test void uncaughtExceptionProducesOneIncompleteControlledTerminalObservation() throws Exception {
        MockHttpServletRequest request=request("GET","/raw/error/path");
        assertThatThrownBy(()->filter.doFilter(request,new MockHttpServletResponse(),(req,res)->{
            throw new ServletException("raw-private-exception-message");
        })).isInstanceOf(ServletException.class);
        ArgumentCaptor<HttpTelemetryObservation> captured=ArgumentCaptor.forClass(HttpTelemetryObservation.class);
        verify(emitter).emit(org.mockito.ArgumentMatchers.any(),captured.capture());
        assertThat(captured.getValue().completionState()).isEqualTo("EXCEPTION");
        assertThat(captured.getValue().responseMeasurementComplete()).isFalse();
        assertThat(captured.getValue().errorCategory()).isEqualTo("APPLICATION_EXCEPTION");
        assertThat(captured.getValue().toString()).doesNotContain("raw-private-exception-message","/raw/error/path");
    }

    private static MockHttpServletRequest request(String method,String uri){
        MockHttpServletRequest request=new MockHttpServletRequest(method,uri);
        request.setAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE,
                new RequestTelemetryContext("0123456789abcdef0123456789abcdef", RequestIdOrigin.APPLICATION_GENERATED,
                        Instant.parse("2026-10-04T00:00:00Z"),"nexus-hr"));
        return request;
    }

    private void assertAsyncTerminal(String state,String category,boolean error) throws Exception {
        MockHttpServletRequest request=request("POST","/async/private-id");request.setAsyncSupported(true);
        request.setContent("partially-consumed-secret".getBytes(StandardCharsets.UTF_8));
        MockHttpServletResponse response=new MockHttpServletResponse();
        filter.doFilter(request,response,(req,res)->{
            req.getInputStream().readNBytes(4);
            req.setAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE,"/async/{id}");
            res.getOutputStream().write(new byte[]{1,2,3});
            req.startAsync();
        });
        MockAsyncContext async=(MockAsyncContext)request.getAsyncContext();
        AsyncListener listener=async.getListeners().getFirst();
        AtomicBoolean workerContextLeaked=new AtomicBoolean(true);
        Thread worker=new Thread(()->{try{
            workerContextLeaked.set(RequestTelemetryContextHolder.current().isPresent());
            AsyncEvent event=new AsyncEvent(async,async.getRequest(),async.getResponse(),
                    error?new java.io.IOException("private-worker-error"):null);
            if(error)listener.onError(event);else listener.onTimeout(event);
            async.complete();
        }catch(Exception exception){throw new AssertionError(exception);}});
        worker.start();worker.join();
        ArgumentCaptor<RequestTelemetryContext> contexts=ArgumentCaptor.forClass(RequestTelemetryContext.class);
        ArgumentCaptor<HttpTelemetryObservation> observations=ArgumentCaptor.forClass(HttpTelemetryObservation.class);
        verify(emitter,times(1)).begin(contexts.capture());
        verify(emitter,timeout(1000).times(1)).emit(contexts.capture(),observations.capture());
        assertThat(contexts.getAllValues()).extracting(RequestTelemetryContext::requestId)
                .containsOnly("0123456789abcdef0123456789abcdef");
        assertThat(workerContextLeaked).isFalse();
        assertThat(observations.getValue().completionState()).isEqualTo(state);
        assertThat(observations.getValue().errorCategory()).isEqualTo(category);
        assertThat(observations.getValue().requestMeasurementComplete()).isFalse();
        assertThat(observations.getValue().responseMeasurementComplete()).isFalse();
        assertThat(observations.getValue().requestBytes()).isEqualTo(4);
        assertThat(observations.getValue().responseBytes()).isEqualTo(3);
    }
}
