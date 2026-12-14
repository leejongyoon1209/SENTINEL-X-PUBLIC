package io.sentinelx.nexushr.auth.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import io.sentinelx.nexushr.auth.telemetry.ClientAddressResolver;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestIdOrigin;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContextFactory;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContextHolder;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.D1Admission;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.IngressEvidence;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.OwnerD1RuntimeProvider;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE+1) // Reserve the first slot for optional pre-ingress HTTPS authorization.
public class RequestCorrelationFilter extends OncePerRequestFilter {
    public static final String REQUEST_ID_ATTRIBUTE = "requestId";
    public static final String TELEMETRY_CONTEXT_ATTRIBUTE =
            "io.sentinelx.nexushr.telemetry.v2.request-context";
    public static final String ORIGIN_HEADER = "X-Sentinel-Request-ID-Origin";
    private static final Pattern CANONICAL_REQUEST_ID = Pattern.compile("^[0-9a-f]{32}$");
    private final ClientAddressResolver clientAddressResolver;
    private final RequestTelemetryContextFactory contextFactory;
    private final SecureRandom random;
    private final D1Admission admission;
    private final OwnerD1RuntimeProvider runtimeAdmission;

    @Autowired
    public RequestCorrelationFilter(ClientAddressResolver clientAddressResolver,
            RequestTelemetryContextFactory contextFactory, D1Admission admission,
            org.springframework.beans.factory.ObjectProvider<OwnerD1RuntimeProvider> runtime) {
        this.clientAddressResolver=clientAddressResolver;
        this.contextFactory=contextFactory;
        this.random=new SecureRandom();
        this.admission=admission;
        this.runtimeAdmission=runtime.getIfAvailable();
    }

    public RequestCorrelationFilter(ClientAddressResolver clientAddressResolver,
            RequestTelemetryContextFactory contextFactory, D1Admission admission) {
        this.clientAddressResolver=clientAddressResolver;
        this.contextFactory=contextFactory;
        this.random=new SecureRandom();
        this.admission=admission;
        this.runtimeAdmission=null;
    }

    public RequestCorrelationFilter(
            ClientAddressResolver clientAddressResolver, RequestTelemetryContextFactory contextFactory) {
        this(clientAddressResolver, contextFactory, new SecureRandom());
    }

    RequestCorrelationFilter(
            ClientAddressResolver clientAddressResolver,
            RequestTelemetryContextFactory contextFactory,
            SecureRandom random) {
        this.clientAddressResolver = clientAddressResolver;
        this.contextFactory = contextFactory;
        this.random = random;
        this.admission = new D1Admission();
        this.runtimeAdmission=null;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        RequestTelemetryContext context = existingContext(request);
        if (context == null) {
            boolean trustedPeer = clientAddressResolver.isTrustedPeer(request);
            String supplied = request.getHeader("X-Request-ID");
            String suppliedOrigin = request.getHeader(ORIGIN_HEADER);
            boolean trustedEdgeIdentity = trustedPeer
                    && supplied != null
                    && CANONICAL_REQUEST_ID.matcher(supplied).matches()
                    && RequestIdOrigin.EDGE_GENERATED.name().equals(suppliedOrigin);
            String requestId = trustedEdgeIdentity ? supplied : generatedRequestId();
            RequestIdOrigin origin = trustedEdgeIdentity
                    ? RequestIdOrigin.EDGE_GENERATED
                    : RequestIdOrigin.APPLICATION_GENERATED;
            context = contextFactory.create(requestId, origin, clientAddressResolver.resolveCanonical(request));
            request.setAttribute(TELEMETRY_CONTEXT_ATTRIBUTE, context);
        }
        request.setAttribute(REQUEST_ID_ATTRIBUTE, context.requestId());
        response.setHeader("X-Request-ID", context.requestId());
        if(runtimeAdmission!=null)runtimeAdmission.admit(request,context);
        else if(admission.selected())admission.admit(request,context);
        else legacyObserve(request,context);
        boolean returned=false;
        try (RequestTelemetryContextHolder.Scope ignored = RequestTelemetryContextHolder.open(context)) {
            chain.doFilter(request, response);
            returned=true;
        } finally {
            if(context.d1Selected()) {
                try {
                    if(!returned||request.isAsyncStarted()||request.getDispatcherType()!=jakarta.servlet.DispatcherType.REQUEST)
                        D1Admission.unavailable(context,"D1_UNSUPPORTED_COMPLETION");
                    else IngressEvidence.complete(context,true);
                } catch(RuntimeException failure) { D1Admission.unavailable(context,"D1_SOURCE_UNAVAILABLE"); }
            } else if(returned) IngressEvidence.complete(context,!request.isAsyncStarted());
        }
    }

    private static void legacyObserve(HttpServletRequest request, RequestTelemetryContext context) {
        if(context.ingressReceipt()!=null&&(!"POST".equals(request.getMethod())||!"/api/auth/login".equals(request.getRequestURI())||request.getQueryString()!=null))
            throw new IllegalStateException("B3_INGRESS_ROUTE");
        if(context.ingressReceipt()!=null&&java.util.Collections.list(request.getHeaders("X-Sentinel-Correlation")).size()!=1)
            throw new IllegalStateException("B3_CORRELATION_HEADER_AMBIGUOUS");
        io.sentinelx.nexushr.auth.telemetry.v2.evidence.IngressEvidence.observe(context,request.getHeader("X-Sentinel-Correlation"));
    }

    @Override
    protected void doFilterNestedErrorDispatch(HttpServletRequest request,HttpServletResponse response,FilterChain chain)
            throws ServletException,IOException {
        RequestTelemetryContext context=existingContext(request);
        if(context!=null&&context.d1Selected())D1Admission.unavailable(context,"D1_UNSUPPORTED_DISPATCH");
        chain.doFilter(request,response);
    }

    @Override
    protected boolean shouldNotFilterAsyncDispatch() {
        return false;
    }

    @Override
    protected boolean shouldNotFilterErrorDispatch() {
        return false;
    }

    private static RequestTelemetryContext existingContext(HttpServletRequest request) {
        Object value = request.getAttribute(TELEMETRY_CONTEXT_ATTRIBUTE);
        return value instanceof RequestTelemetryContext context ? context : null;
    }

    private String generatedRequestId() {
        byte[] bytes = new byte[16];
        random.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }
}
