package io.sentinelx.nexushr.auth.telemetry.v2.http;

import static io.sentinelx.nexushr.auth.telemetry.v2.http.D1ServletSecurityTests.*;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import io.sentinelx.nexushr.auth.security.RequestCorrelationFilter;
import io.sentinelx.nexushr.auth.telemetry.ClientAddressResolver;
import io.sentinelx.nexushr.auth.telemetry.v2.*;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.*;
import jakarta.servlet.DispatcherType;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.*;
import org.springframework.transaction.support.TransactionTemplate;

class D1AdmissionLifecycleTests {
    @TempDir Path temp;
    @Test void disabledProducerPreservesUnresolvedNormalContextBehavior() {
        var producer=new ProducerEvidence();
        assertThat(producer.allowSource(null)).isTrue();
        assertThat(producer.allowTerminal(null)).isTrue();
        assertThat(producer.runFor(null,NORMAL)).isEqualTo(NORMAL);
        assertThat(producer.source(null,"AUTH","AUTHENTICATION_ATTEMPT")).isNull();
    }
    @Test void resolverExceptionTextIsNeverAnAdmissionDiagnostic() throws Exception {
        var f=new Fixture(TENANT,100);
        var admission=new D1Admission(f.ingress,f.producer,(D1Admission.ServerBindingResolver) context->{
            throw new IllegalStateException("D1_REDACTION_CANARY");
        },CLOCK);
        var filter=new RequestCorrelationFilter(mock(ClientAddressResolver.class),mock(RequestTelemetryContextFactory.class),admission);
        var response=new MockHttpServletResponse();
        filter.doFilter(f.request,response,(request,reply)->((jakarta.servlet.http.HttpServletResponse)reply).setStatus(401));
        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(f.context.snapshot().unavailable()).containsEntry("d1_admission","D1_SOURCE_UNAVAILABLE");
        assertThat(f.context.snapshot().unavailable().toString()+f.journal()+response.getContentAsString()).doesNotContain("REDACTION_CANARY");
        assertThat(f.context.ingressReceipt()).isNull();
        assertThat(RequestTelemetryContextHolder.current()).isEmpty();
    }
    final class Fixture {
        final Path root;
        final ProducerEvidence producer;
        final IngressEvidence ingress;
        final D1Admission admission;
        final RequestTelemetryContext context;
        final MockHttpServletRequest request = new MockHttpServletRequest();
        Fixture(UUID tenant, int journalLimit) throws Exception {
            root = Files.createDirectory(temp.resolve(UUID.randomUUID().toString()));
            var scope = scope(tenant);
            producer = new ProducerEvidence(scope,new ProducerEvidenceJournal(root.resolve("b1"),500),CLOCK);
            ingress = new IngressEvidence(scope,new ProducerEvidenceJournal(root.resolve("b3"),journalLimit),CLOCK);
            admission = new D1Admission(ingress,producer,binding(scope,NOW.plusSeconds(10)),CLOCK);
            context = new RequestTelemetryContext(UUID.randomUUID().toString().replace("-",""),RequestIdOrigin.APPLICATION_GENERATED,NOW,"nexus-hr");
            context.enrichSource(identity(PseudonymDomain.SOURCE,"c".repeat(64)));
            request.setMethod("POST");request.setRequestURI(LOGIN);
            request.addHeader("X-Sentinel-Correlation",TOKEN);
            request.setAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE,context);
        }
        RequestCorrelationFilter filter() {
            return new RequestCorrelationFilter(mock(ClientAddressResolver.class),mock(RequestTelemetryContextFactory.class),admission);
        }
        String journal() throws Exception {
            try(var files=Files.list(root.resolve("b3"))) {
                var result=new StringBuilder();
                for(var file:files.sorted().toList())result.append(Files.readString(file));
                return result.toString();
            }
        }
    }

    @ParameterizedTest @ValueSource(strings={"ERROR","ASYNC"})
    void unsupportedDispatchRefusesEnrollmentAndCleansThread(String dispatch) throws Exception {
        var f=new Fixture(TENANT,100);
        f.request.setDispatcherType(DispatcherType.valueOf(dispatch));
        if(dispatch.equals("ASYNC"))f.request.setAttribute("jakarta.servlet.async.request_uri",LOGIN);
        f.filter().doFilter(f.request,new MockHttpServletResponse(),(request,response)->
                assertThat(RequestTelemetryContextHolder.current()).contains(f.context));
        assertThat(f.context.snapshot().unavailable()).containsEntry("d1_admission","D1_UNSUPPORTED_DISPATCH");
        assertThat(f.context.ingressReceipt()).isNull();
        assertThat(f.journal()).doesNotContain("\"phase\":\"INGRESS\"");
        assertThat(RequestTelemetryContextHolder.current()).isEmpty();
    }
    @Test void exceptionAfterIngressRetainsUncertaintyAndCleansThread() throws Exception {
        var f=new Fixture(TENANT,100);
        assertThatThrownBy(()->f.filter().doFilter(f.request,new MockHttpServletResponse(),(request,response)->{
            throw new java.io.IOException("synthetic disconnect");
        })).isInstanceOf(java.io.IOException.class);
        assertThat(f.context.snapshot().unavailable()).containsKey("d1_admission");
        assertThat(f.journal()).contains("INGRESS","SOURCE_UNKNOWN").doesNotContain("PIPELINE_RETURNED");
        assertThat(RequestTelemetryContextHolder.current()).isEmpty();
    }
    @Test void startedAsyncCannotClaimCompletedResearchPipeline() throws Exception {
        var f=new Fixture(TENANT,100);f.request.setAsyncSupported(true);
        f.filter().doFilter(f.request,new MockHttpServletResponse(),(request,response)->request.startAsync());
        assertThat(f.context.snapshot().unavailable()).containsKey("d1_admission");
        assertThat(f.journal()).contains("SOURCE_UNKNOWN").doesNotContain("PIPELINE_RETURNED");
        f.request.getAsyncContext().complete();
        assertThat(RequestTelemetryContextHolder.current()).isEmpty();
    }
    @Test void receiptPersistenceFailureCannotRetainResearchAttribution() throws Exception {
        var f=new Fixture(TENANT,1);
        f.admission.admit(f.request,f.context);
        assertThat(f.context.snapshot().unavailable()).containsKey("d1_admission");
        assertThat(f.producer.allowSource(f.context)).isFalse();
        assertThat(f.journal()).doesNotContain("\"phase\":\"INGRESS\"");
        assertThat(f.journal()).contains("ENROLLED");
        f.admission.admit(f.request,f.context);
        assertThat(f.journal()).doesNotContain("\"phase\":\"INGRESS\"");
    }
    @Test void closedFenceBeforeAdmissionRefusesResearch() throws Exception {
        var f=new Fixture(TENANT,100);f.producer.fence();
        f.admission.admit(f.request,f.context);
        assertThat(f.context.snapshot().unavailable()).containsKey("d1_admission");
        assertThat(f.producer.allowSource(f.context)).isFalse();
    }
    @ParameterizedTest @ValueSource(strings={"missing","source","account","fixture","tenant","route","epoch"})
    void serverBindingAndObservedScopeMustAgree(String kind) throws Exception {
        var f=new Fixture(TENANT,100);
        var expected=scope(TENANT);
        var supplied=expected;
        if(kind.equals("fixture"))supplied=new ProducerEvidence.Scope(expected.runId(),expected.tenantId(),"d".repeat(64),
                expected.schemaSha256(),expected.scopeSha256(),expected.epochs(),expected.accounts(),expected.start(),expected.end());
        if(kind.equals("tenant"))f.context.enrichTenant(UUID.randomUUID());
        if(kind.equals("route"))f.request.setRequestURI("/api/auth/login");
        var value=binding(supplied,NOW.plusSeconds(10));
        if(kind.equals("source")||kind.equals("account"))value=new D1Admission.Binding(value.scope(),value.attempt(),value.index(),value.transport(),value.token(),value.expires(),
                identity(PseudonymDomain.SOURCE,kind.equals("source")?"d".repeat(64):"c".repeat(64)),
                identity(PseudonymDomain.ACCOUNT,kind.equals("account")?"d".repeat(64):"b".repeat(64)),value.opportunities());
        if(kind.equals("epoch"))value=new D1Admission.Binding(value.scope(),value.attempt(),value.index(),value.transport(),value.token(),value.expires(),
                new PseudonymIdentifier(PseudonymDomain.SOURCE,"c".repeat(64),"wrong-version","run-epoch-001"),value.account(),value.opportunities());
        final var selected=value;
        var admission=new D1Admission(f.ingress,f.producer,(D1Admission.ServerBindingResolver) context->kind.equals("missing")?null:selected,CLOCK);
        admission.admit(f.request,f.context);
        String reason=switch(kind) {
            case "missing" -> "D1_MISSING_AUTHORIZED_CONTEXT";
            case "source" -> "D1_SOURCE_MISMATCH";
            case "account" -> "D1_ACCOUNT_MISMATCH";
            case "fixture" -> "D1_FIXTURE_MISMATCH";
            case "tenant" -> "D1_TENANT_MISMATCH";
            case "epoch" -> "D1_EPOCH_MISMATCH";
            default -> "D1_UNSUPPORTED_SOURCE";
        };
        assertThat(f.context.snapshot().unavailable()).containsEntry("d1_admission",reason);
        assertThat(f.producer.allowSource(f.context)).isFalse();
        assertThat(f.journal()).doesNotContain("\"phase\":\"INGRESS\"");
    }
    @Test void fenceAfterIngressRefusesLaterSourceEmission() throws Exception {
        var f=new Fixture(TENANT,100);f.admission.admit(f.request,f.context);
        assertThat(f.context.ingressReceipt()).isNotNull();
        f.producer.fence();
        assertThat(f.producer.allowSource(f.context)).isFalse();
        assertThat(f.context.snapshot().unavailable()).containsEntry("d1_admission","D1_FENCE_CLOSED");
        assertThat(f.journal()).contains("INGRESS").doesNotContain("EVENT_CREATED");
    }
    @Test void observedTenantConflictQuarantinesEvidenceWithoutPrefillingApplicationContext() throws Exception {
        var f=new Fixture(TENANT,100);f.admission.admit(f.request,f.context);
        assertThat(f.context.snapshot().tenantId()).isNull();
        assertThat(f.context.researchSnapshot().tenantId()).isEqualTo(TENANT);
        f.context.enrichTenant(UUID.randomUUID());
        assertThat(f.producer.allowSource(f.context)).isFalse();
        assertThat(f.context.snapshot().unavailable()).containsKey("d1_admission");
    }
    @Test void concurrentTenantContextsRemainSeparateOnReusedWorkerThreads() throws Exception {
        UUID other=UUID.fromString("20000000-0000-4000-8000-000000000002");
        var first=new Fixture(TENANT,100);var second=new Fixture(other,100);
        var pool=Executors.newFixedThreadPool(2);var start=new CountDownLatch(1);
        try {
            var tasks=new ArrayList<Future<?>>();
            for(var f:List.of(first,second))tasks.add(pool.submit(()->{
                try {
                    assertThat(start.await(5,TimeUnit.SECONDS)).isTrue();
                    f.filter().doFilter(f.request,new MockHttpServletResponse(),(request,response)->
                            assertThat(RequestTelemetryContextHolder.current()).contains(f.context));
                    assertThat(RequestTelemetryContextHolder.current()).isEmpty();
                } catch(Exception failure){throw new RuntimeException(failure);}
            }));
            start.countDown();for(var task:tasks)task.get(10,TimeUnit.SECONDS);
            assertThat(first.journal()).contains(TENANT.toString()).doesNotContain(other.toString());
            assertThat(second.journal()).contains(other.toString()).doesNotContain(TENANT.toString());
        } finally {pool.shutdownNow();}
    }
    @Test void rollbackIsRecordedForOriginalHttpEventWithoutClaimingCommit() throws Exception {
        var f=new Fixture(TENANT,100);f.admission.admit(f.request,f.context);
        f.context.enrichTenant(TENANT);
        f.context.enrichAccount(identity(PseudonymDomain.ACCOUNT,"b".repeat(64)));
        var repository=mock(HttpTelemetryOutboxRepository.class);
        var service=new HttpTelemetryDurabilityService(new HttpTelemetryProperties(true,NORMAL,false,null,null,3,10),privacy(),
                new HttpTelemetrySourceEventFactory(JSON,privacy()),repository,CLOCK,f.producer);
        var tx=new TransactionTemplate(new LocalTransactions());
        UUID id=tx.execute(status->{
            UUID event=service.persistRequest(f.context,new HttpTelemetryObservation("POST",LOGIN,0,true,401,0,true,100,"COMPLETED",null,NOW));
            status.setRollbackOnly();return event;
        });
        assertThat(id).isNotNull();
        verify(repository).insert(eq(id),eq(RUN),any(),eq(f.context.requestId()),any(),eq(NOW));
        assertThat(f.journal()).contains(id.toString(),"OUTBOX_TX","ROLLED_BACK").doesNotContain("COMMITTED");
    }
    @Test void writeAfterCompletionCannotAppendSuccessfulStoreOrTransaction() throws Exception {
        var f=new Fixture(TENANT,100);f.admission.admit(f.request,f.context);
        f.context.enrichTenant(TENANT);f.context.enrichAccount(identity(PseudonymDomain.ACCOUNT,"b".repeat(64)));
        var event=new HttpTelemetrySourceEventFactory(JSON,privacy()).request(f.context,observation());
        IngressEvidence.created(f.context,"HTTP_REQUEST",event.eventId(),event.payload());
        IngressEvidence.complete(f.context,true);
        IngressEvidence.stored(f.context,"HTTP_REQUEST",event.eventId(),RUN);
        assertThat(f.context.snapshot().unavailable()).containsEntry("d1_admission","D1_WRITE_AFTER_COMPLETION");
        assertThat(f.journal()).contains("PIPELINE_RETURNED","SOURCE_UNKNOWN").doesNotContain("OUTBOX_INSERT_RETURNED","OUTBOX_TX");
    }
    @Test void fenceClosesAtEnrolledWriteDuringRegistrationWithoutTimingSleep() throws Exception {
        var f=new Fixture(TENANT,100);
        var reached=new java.util.concurrent.atomic.AtomicBoolean();
        var registrationClock=new java.time.Clock() {
            @Override public java.time.ZoneId getZone(){return java.time.ZoneOffset.UTC;}
            @Override public java.time.Clock withZone(java.time.ZoneId zone){return this;}
            @Override public java.time.Instant instant(){reached.set(true);f.producer.fence();return NOW;}
        };
        var ingress=new IngressEvidence(scope(TENANT),new ProducerEvidenceJournal(f.root.resolve("scheduled-b3"),100),registrationClock);
        new D1Admission(ingress,f.producer,binding(scope(TENANT),NOW.plusSeconds(10)),CLOCK).admit(f.request,f.context);
        assertThat(reached).isTrue();
        assertThat(f.context.snapshot().unavailable()).containsKey("d1_admission");
        assertThat(f.producer.allowSource(f.context)).isFalse();
        try(var files=Files.list(f.root.resolve("scheduled-b3"))) {
            var text=new StringBuilder();for(var file:files.toList())text.append(Files.readString(file));
            assertThat(text.toString()).contains("ENROLLED").doesNotContain("\"phase\":\"INGRESS\"","EVENT_CREATED");
        }
    }
    @Test void failedOutboxInsertCannotCreateResponseOrCommittedSource() throws Exception {
        var f=new Fixture(TENANT,100);f.admission.admit(f.request,f.context);
        f.context.enrichTenant(TENANT);f.context.enrichAccount(identity(PseudonymDomain.ACCOUNT,"b".repeat(64)));
        var repository=mock(HttpTelemetryOutboxRepository.class);
        doThrow(new IllegalStateException("synthetic insert failure")).when(repository).insert(any(),any(),any(),any(),any(),any());
        var service=new HttpTelemetryDurabilityService(new HttpTelemetryProperties(true,NORMAL,false,null,null,3,10),privacy(),
                new HttpTelemetrySourceEventFactory(JSON,privacy()),repository,CLOCK,f.producer);
        new TransactionTemplate(new LocalTransactions()).executeWithoutResult(status->{
            assertThat(service.persistRequest(f.context,observation())).isNull();status.setRollbackOnly();
        });
        assertThat(service.persistResponse(f.context,observation())).isNull();
        verify(repository,times(1)).insert(any(),any(),eq(HttpTelemetryProperties.REQUEST_TOPIC),any(),any(),any());
        verify(repository,never()).insert(any(),any(),eq(HttpTelemetryProperties.RESPONSE_TOPIC),any(),any(),any());
        assertThat(f.journal()).contains("SOURCE_UNKNOWN").doesNotContain("OUTBOX_INSERT_RETURNED","COMMITTED","HTTP_RESPONSE");
    }
    @Test void repeatedDispatchCannotAddAnotherReceipt() throws Exception {
        var f=new Fixture(TENANT,100);
        f.filter().doFilter(f.request,new MockHttpServletResponse(),(request,response)->{});
        f.request.setDispatcherType(DispatcherType.ERROR);
        f.filter().doFilter(f.request,new MockHttpServletResponse(),(request,response)->{});
        assertThat(f.journal().split("\"phase\":\"INGRESS\"",-1)).hasSize(2);
        assertThat(f.context.snapshot().unavailable()).containsEntry("d1_admission","D1_UNSUPPORTED_DISPATCH");
        assertThat(RequestTelemetryContextHolder.current()).isEmpty();
    }
    @Test void fenceBeforeAuthObservationMustRemainUnknownRatherThanFabricatingAuth() throws Exception {
        var f=new Fixture(TENANT,100);f.admission.admit(f.request,f.context);
        f.ingress.closeFence();
        IngressEvidence.authReached(f.context);
        IngressEvidence.complete(f.context,true);
        assertThat(f.context.snapshot().unavailable()).containsKey("d1_admission");
        assertThat(f.journal()).contains("SOURCE_UNKNOWN").doesNotContain("AUTH_SERVICE_REACHED","EVENT_CREATED","PIPELINE_RETURNED");
    }
    static HttpTelemetryObservation observation() {
        return new HttpTelemetryObservation("POST",LOGIN,0,true,401,0,true,100,"COMPLETED",null,NOW);
    }
    @Test void nestedErrorDispatchCannotBypassTheInFlightResearchGuard() throws Exception {
        var f=new Fixture(TENANT,100);
        var filter=f.filter();
        var response=new MockHttpServletResponse();
        filter.doFilter(f.request,response,(request,outerResponse)->{
            f.request.setDispatcherType(DispatcherType.ERROR);
            filter.doFilter(f.request,response,(nested,nestedResponse)->{
                assertThat(f.context.researchQuarantined()).isTrue();
                assertThat(RequestTelemetryContextHolder.current()).contains(f.context);
            });
            f.request.setDispatcherType(DispatcherType.REQUEST);
        });
        assertThat(f.context.snapshot().unavailable()).containsEntry("d1_admission","D1_UNSUPPORTED_DISPATCH");
        assertThat(f.journal()).contains("SOURCE_UNKNOWN").doesNotContain("PIPELINE_RETURNED");
        assertThat(f.journal().split("\"phase\":\"INGRESS\"",-1)).hasSize(2);
        assertThat(RequestTelemetryContextHolder.current()).isEmpty();
    }
}
