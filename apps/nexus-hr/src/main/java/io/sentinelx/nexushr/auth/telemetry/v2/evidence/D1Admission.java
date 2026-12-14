package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import io.sentinelx.nexushr.auth.telemetry.v2.PseudonymIdentifier;
import io.sentinelx.nexushr.auth.telemetry.v2.PseudonymDomain;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

/** Synthetic offline injection only. This component neither issues grants nor enables runtime enrollment. */
@Component
public final class D1Admission {
    // Concrete provider is separately configured and tested; this marker grants
    // nothing. The default resolver below remains disabled/null. It is not a
    // statement of deployed, installed or runtime qualification.
    public static final String AUTHORIZED_RUNTIME_PROVIDER = OwnerD1RuntimeProvider.VERSION;
    private static final java.util.Set<String> SAFE_REASONS=java.util.Set.of(
            "D1_BINDING_INVALID","D1_MISSING_AUTHORIZED_CONTEXT","D1_UNSUPPORTED_DISPATCH",
            "D1_UNSUPPORTED_SOURCE","D1_CORRELATION_CONFLICT","D1_UNTRUSTED_RUN_CLAIM",
            "D1_EXPIRED_CONTEXT","D1_SOURCE_MISMATCH","D1_ACCOUNT_MISMATCH","D1_TENANT_MISMATCH",
            "D1_FIXTURE_MISMATCH","D1_EPOCH_MISMATCH","D1_SCOPE_MISMATCH","D1_SOURCE_UNAVAILABLE",
            "D1_FENCE_CLOSED","D1_REPLAY_OR_COLLISION","D1_QUARANTINED","D1_WRITE_AFTER_COMPLETION",
            "D1_B1_EVIDENCE_UNAVAILABLE","D1_UNSUPPORTED_COMPLETION","D1_PSEUDONYM_DOMAIN_MISMATCH");
    private final IngressEvidence ingress;
    private final ProducerEvidence producer;
    private final ServerBindingResolver resolver;
    private final Clock clock;
    private final boolean f2LocalPair;

    public D1Admission() { ingress=null;producer=null;resolver=null;clock=Clock.systemUTC();f2LocalPair=false; }

    @FunctionalInterface
    public interface ServerBindingResolver { Binding resolve(RequestTelemetryContext context); }

    public D1Admission(IngressEvidence ingress, ProducerEvidence producer, Binding binding, Clock clock) {
        this(ingress,producer,context->binding,clock);
    }

    D1Admission(IngressEvidence ingress, ProducerEvidence producer, Binding binding, Clock clock,
            boolean f2LocalPair) {
        this(ingress,producer,context->binding,clock,f2LocalPair);
    }

    public D1Admission(IngressEvidence ingress, ProducerEvidence producer, ServerBindingResolver resolver, Clock clock) {
        this(ingress,producer,resolver,clock,false);
    }

    private D1Admission(IngressEvidence ingress, ProducerEvidence producer, ServerBindingResolver resolver,
            Clock clock, boolean f2LocalPair) {
        this.ingress=java.util.Objects.requireNonNull(ingress);
        this.producer=java.util.Objects.requireNonNull(producer);
        this.resolver=java.util.Objects.requireNonNull(resolver);
        this.clock=java.util.Objects.requireNonNull(clock);
        this.f2LocalPair=f2LocalPair;
    }

    public record Binding(ProducerEvidence.Scope scope, UUID attempt, int index, UUID transport,
            String token, Instant expires, PseudonymIdentifier source, PseudonymIdentifier account,
            Map<String,String> opportunities) {
        public Binding {
            java.util.Objects.requireNonNull(scope);
            java.util.Objects.requireNonNull(attempt);
            java.util.Objects.requireNonNull(transport);
            java.util.Objects.requireNonNull(expires);
            java.util.Objects.requireNonNull(source);
            java.util.Objects.requireNonNull(account);
            if(source.domain()!=PseudonymDomain.SOURCE||account.domain()!=PseudonymDomain.ACCOUNT)
                throw new IllegalArgumentException("D1_PSEUDONYM_DOMAIN_MISMATCH");
            opportunities=Map.copyOf(opportunities);
            if(token==null||!token.matches("[0-9a-f]{32}")||index<0||index>=4096)
                throw new IllegalArgumentException("D1_BINDING_INVALID");
        }
        @Override public String toString() { return "Binding[RESTRICTED_OFFLINE]"; }
    }

    public boolean selected() { return resolver!=null; }

    public void admit(HttpServletRequest request, RequestTelemetryContext context) {
        if(!selected())return;
        context.selectD1Admission();
        try {
            Binding binding=resolver.resolve(context);
            if(binding==null)throw new IllegalArgumentException("D1_MISSING_AUTHORIZED_CONTEXT");
            if(request.getDispatcherType()!=DispatcherType.REQUEST||request.isAsyncStarted())
                throw new IllegalArgumentException("D1_UNSUPPORTED_DISPATCH");
            if (f2LocalPair ? !f2RouteAllowed(binding.index(),request.getMethod(),
                    request.getRequestURI(),request.getQueryString())
                    : !"POST".equals(request.getMethod())
                    ||!"/api/v1/auth/login".equals(request.getRequestURI())
                    ||request.getQueryString()!=null)
                throw new IllegalArgumentException("D1_UNSUPPORTED_SOURCE");
            var correlations=request.getHeaders("X-Sentinel-Correlation");
            if(correlations==null||!correlations.hasMoreElements()
                    ||!binding.token().equals(correlations.nextElement())||correlations.hasMoreElements())
                throw new IllegalArgumentException("D1_CORRELATION_CONFLICT");
            if(request.getHeader("X-Sentinel-Run-ID")!=null||request.getHeader("X-Research-Run-ID")!=null)
                throw new IllegalArgumentException("D1_UNTRUSTED_RUN_CLAIM");
            Instant now=clock.instant();
            if(now.isBefore(binding.scope().start())||!now.isBefore(binding.scope().end())
                    ||!now.isBefore(binding.expires()))throw new IllegalArgumentException("D1_EXPIRED_CONTEXT");
            // These values are independently injected server bindings, never parsed from credentials or headers.
            requireEpoch(binding.scope(),binding.source());
            requireEpoch(binding.scope(),binding.account());
            var observed=context.snapshot();
            if(observed.tenantId()!=null&&!binding.scope().tenantId().equals(observed.tenantId()))
                throw new IllegalArgumentException("D1_TENANT_MISMATCH");
            if(observed.accountKey()!=null) {
                requireEpoch(binding.scope(),observed.accountKey());
                if(!binding.account().equals(observed.accountKey()))throw new IllegalArgumentException("D1_ACCOUNT_MISMATCH");
            }
            if(observed.sourceId()!=null)requireEpoch(binding.scope(),observed.sourceId());
            if(!binding.source().equals(context.snapshot().sourceId()))
                throw new IllegalArgumentException("D1_SOURCE_MISMATCH");
            if(!binding.scope().accounts().contains(binding.account().value()))
                throw new IllegalArgumentException("D1_ACCOUNT_MISMATCH");
            context.bindResearchEvidence(binding.scope().tenantId(),binding.account());
            synchronized(producer) {
                ingress.enroll(context,binding.scope(),binding.attempt(),binding.index(),binding.transport(),
                        binding.token(),producer,binding.opportunities());
                try {
                    IngressEvidence.observe(context,binding.token());
                    if(context.snapshot().unavailable().containsKey("d1_admission"))
                        throw new IllegalStateException("D1_SOURCE_UNAVAILABLE");
                }
                catch(RuntimeException failure) { producer.rejectAdmission(context);throw failure; }
            }
        } catch(RuntimeException failure) {
            producer.rejectAdmission(context);
            unavailable(context,reason(failure));
        }
    }

    /** Only the separately pinned F2 synthetic profile can select this route table. */
    static boolean f2RouteAllowed(int index,String method,String path,String query) {
        if (index==0)return "POST".equals(method)&&"/api/v1/auth/login".equals(path)&&query==null;
        if (index==9)return "POST".equals(method)&&"/api/v1/auth/logout".equals(path)&&query==null;
        if (index<1||index>8||!"GET".equals(method)||path==null)return false;
        String base="/api/v1/lab/f2/";
        if ((base+"index").equals(path)||(base+"guides").equals(path)
                ||path.matches("/api/v1/lab/f2/records/s[1-4]"))return query==null;
        return (base+"records").equals(path)
                &&query!=null&&query.matches("kind=(all|policy|benefit)&page=[12]");
    }

    public static void unavailable(RequestTelemetryContext context, String reason) {
        if(!context.snapshot().unavailable().containsKey("d1_admission"))context.markUnavailable("d1_admission",reason);
        context.quarantineResearch();
        try { IngressEvidence.failed(context); } catch(RuntimeException ignored) { /* already unavailable */ }
    }

    static void requireScope(ProducerEvidence.Scope actual,ProducerEvidence.Scope expected) {
        if(actual==null||expected==null)throw new IllegalArgumentException("D1_MISSING_AUTHORIZED_CONTEXT");
        if(!actual.tenantId().equals(expected.tenantId()))throw new IllegalArgumentException("D1_TENANT_MISMATCH");
        if(!actual.fixtureSha256().equals(expected.fixtureSha256()))throw new IllegalArgumentException("D1_FIXTURE_MISMATCH");
        if(!actual.epochs().equals(expected.epochs()))throw new IllegalArgumentException("D1_EPOCH_MISMATCH");
        if(!actual.accounts().equals(expected.accounts()))throw new IllegalArgumentException("D1_ACCOUNT_MISMATCH");
        if(!actual.equals(expected))throw new IllegalArgumentException("D1_SCOPE_MISMATCH");
    }

    private static void requireEpoch(ProducerEvidence.Scope scope,PseudonymIdentifier value) {
        if(!new ProducerEvidence.Epoch(value.keyVersion(),value.keyEpoch()).equals(scope.epochs().get(value.domain().name())))
            throw new IllegalArgumentException("D1_EPOCH_MISMATCH");
    }

    static String reason(RuntimeException failure) {
        String value=failure.getMessage();
        if("B1_CONTEXT_EPOCH".equals(value))return "D1_EPOCH_MISMATCH";
        if("B1_ACCOUNT_SCOPE".equals(value))return "D1_ACCOUNT_MISMATCH";
        if("D1_DUPLICATE_BINDING".equals(value))return "D1_REPLAY_OR_COLLISION";
        return value!=null&&SAFE_REASONS.contains(value)?value:"D1_SOURCE_UNAVAILABLE";
    }
}
