package io.sentinelx.nexushr.auth.telemetry.v2.http;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import io.sentinelx.nexushr.auth.security.RequestCorrelationFilter;
import io.sentinelx.nexushr.auth.telemetry.ClientAddressResolver;
import io.sentinelx.nexushr.auth.telemetry.v2.*;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.*;
import io.sentinelx.nexushr.auth.telemetry.v2.publication.*;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.*;
import org.springframework.transaction.support.*;
import tools.jackson.databind.ObjectMapper;

class B3IngressTests {
    @TempDir Path temp;
    static final Instant NOW=Instant.parse("2026-10-16T00:00:02Z");
    static final UUID RUN=UUID.fromString("11111111-1111-4111-8111-111111111111"), TENANT=UUID.fromString("20000000-0000-4000-8000-000000000001");
    static final UUID ATTEMPT=UUID.fromString("b440a41a-50be-56b6-8a2c-bea59a6225f0"), TRANSPORT=UUID.fromString("13c30364-e012-5947-8277-237dce3c4e31");
    static final Clock CLOCK=Clock.fixed(NOW,ZoneOffset.UTC);
    static final ObjectMapper MAPPER=new ObjectMapper();
    ProducerEvidence.Scope scope(){
        var epochs=new HashMap<String,ProducerEvidence.Epoch>();
        for(String name:List.of("SOURCE","ACCOUNT","ACTOR","INSTANCE"))epochs.put(name,new ProducerEvidence.Epoch(name.toLowerCase()+"-v2","run-epoch-001"));
        return new ProducerEvidence.Scope(RUN,TENANT,"a".repeat(64),"b".repeat(64),"271296f5e37998ca7a5b2674bac335f41753e4646bbe9f8112c3b664b41509a7",epochs,Set.of("a".repeat(64)),NOW.minusSeconds(2),NOW.plusSeconds(58));
    }
    RequestTelemetryContext context(){
        var value=new RequestTelemetryContext("1".repeat(32),RequestIdOrigin.APPLICATION_GENERATED,NOW.minusSeconds(2),"nexus-hr");
        value.enrichTenant(TENANT);value.enrichAccount(new PseudonymIdentifier(PseudonymDomain.ACCOUNT,"a".repeat(64),"account-v2","run-epoch-001"));
        value.enrichSource(new PseudonymIdentifier(PseudonymDomain.SOURCE,"b".repeat(64),"source-v2","run-epoch-001"));return value;
    }
    Map<String,String> opportunities(){return Map.of("HTTP_REQUEST:HTTP_REQUEST","synthetic-request","HTTP_RESPONSE:HTTP_RESPONSE","synthetic-response","AUTH:AUTHENTICATION_ATTEMPT","synthetic-attempt","AUTH:AUTHENTICATION_FAILURE","synthetic-failure");}
    ProducerEvidence producer()throws Exception{return new ProducerEvidence(scope(),new ProducerEvidenceJournal(temp.resolve("b1"),200),CLOCK);}
    IngressEvidence ingress(int limit)throws Exception{return new IngressEvidence(scope(),new ProducerEvidenceJournal(temp.resolve("b3"),limit),CLOCK);}
    void enroll(IngressEvidence ingress,ProducerEvidence producer,RequestTelemetryContext context){ingress.enroll(context,scope(),ATTEMPT,0,TRANSPORT,"78d46365a8825ed58d53d016c4f31860",producer,opportunities());}
    static void begin(){TransactionSynchronizationManager.initSynchronization();TransactionSynchronizationManager.setActualTransactionActive(true);}
    static void end(int status){for(var callback:TransactionSynchronizationManager.getSynchronizations())callback.afterCompletion(status);TransactionSynchronizationManager.clearSynchronization();TransactionSynchronizationManager.setActualTransactionActive(false);}
    @AfterEach void clear(){if(TransactionSynchronizationManager.isSynchronizationActive())TransactionSynchronizationManager.clearSynchronization();TransactionSynchronizationManager.setActualTransactionActive(false);}
    String journal()throws Exception{try(var files=Files.list(temp.resolve("b3"))){var text=new StringBuilder();for(var path:files.sorted().toList())text.append(Files.readString(path));return text.toString();}}
    TelemetryV2Properties privacy(){return new TelemetryV2Properties(true,"test","ingress","nexus-hr",new TelemetryV2Properties.DomainKey("","source-v2","run-epoch-001"),new TelemetryV2Properties.DomainKey("","actor-v2","run-epoch-001"),new TelemetryV2Properties.DomainKey("","account-v2","run-epoch-001"),new TelemetryV2Properties.DomainKey("","instance-v2","run-epoch-001"));}
    @ParameterizedTest @ValueSource(ints={TransactionSynchronization.STATUS_COMMITTED,TransactionSynchronization.STATUS_ROLLED_BACK,TransactionSynchronization.STATUS_UNKNOWN})
    void actualHttpAndAuthSourcesRetainOriginalIdentityAndTransaction(int status)throws Exception{
        var producer=producer();var ingress=ingress(200);var context=context();enroll(ingress,producer,context);
        var request=new MockHttpServletRequest();request.setAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE,context);
        request.setMethod("POST");request.setRequestURI("/api/auth/login");
        request.addHeader("X-Sentinel-Correlation","78d46365a8825ed58d53d016c4f31860");
        var payloads=new ArrayList<String>();
        var httpRepository=mock(HttpTelemetryOutboxRepository.class);
        doAnswer(call->{payloads.add(call.getArgument(4));return null;}).when(httpRepository).insert(any(),any(),any(),any(),any(),any());
        var authRepository=mock(AuthTelemetryOutboxRepository.class);
        doAnswer(call->{payloads.add(call.getArgument(4));return null;}).when(authRepository).insert(any(),any(),any(),any(),any(),any());
        var http=new HttpTelemetryDurabilityService(new HttpTelemetryProperties(true,UUID.randomUUID(),false,null,null,3,10),privacy(),new HttpTelemetrySourceEventFactory(MAPPER,privacy()),httpRepository,CLOCK,producer);
        var auth=new AuthTelemetryDurabilityService(new AuthTelemetryPublicationProperties(true,UUID.randomUUID(),null,false,null,null,3,10),privacy(),new AuthTelemetrySourceEventFactory(MAPPER,CLOCK,privacy()),authRepository,CLOCK,producer);
        var observation=new HttpTelemetryObservation("POST","/api/auth/login",0,true,401,0,true,100,"COMPLETED",null,NOW);
        new RequestCorrelationFilter(mock(ClientAddressResolver.class),mock(RequestTelemetryContextFactory.class)).doFilter(request,new MockHttpServletResponse(),(req,res)->{
            begin();http.persistRequest(context,observation);end(status);
            IngressEvidence.authReached(context);
            begin();auth.independently(context,AuthTelemetryObservation.attempt());end(status);
            begin();auth.independently(context,AuthTelemetryObservation.failure("BAD_CREDENTIALS"));end(status);
            begin();http.persistResponse(context,observation);end(status);
        });
        assertThat(payloads).hasSize(4);assertThat(journal()).contains("INGRESS","AUTH_SERVICE_REACHED","PIPELINE_RETURNED");
        assertThat(journal()).contains(status==TransactionSynchronization.STATUS_COMMITTED?"COMMITTED":status==TransactionSynchronization.STATUS_ROLLED_BACK?"ROLLED_BACK":"UNKNOWN");
        for(String payload:payloads)assertThat(journal()).contains(MAPPER.readTree(payload).path("event_id").asText());
        assertThat(journal()).doesNotContain("malicious-untrusted-header","password","Bearer");
        if(status==TransactionSynchronization.STATUS_COMMITTED){
            Path export=Path.of("build/b3-offline-fixtures").resolve(UUID.randomUUID().toString()).toAbsolutePath();Files.createDirectories(export);
            for(String folder:List.of("b1","b3")){Files.createDirectory(export.resolve(folder));try(var files=Files.list(temp.resolve(folder))){for(Path path:files.toList())Files.copy(path,export.resolve(folder).resolve(path.getFileName()));}}
            Files.writeString(export.resolve("source-events.json"),MAPPER.writeValueAsString(payloads),StandardOpenOption.CREATE_NEW);
            System.out.println("B3_OFFLINE_FIXTURE="+export);
        }
    }
    @ParameterizedTest @ValueSource(strings={"fence","duplicate","token","wrong-tenant","wrong-epoch","wrong-scope","wrong-context","journal"})
    void admissionAndPersistenceRejectWithoutFabricatingIngress(String kind)throws Exception{
        var producer=producer();var ingress=ingress(kind.equals("journal")?1:100);var context=context();
        if(kind.equals("wrong-tenant")){context=new RequestTelemetryContext("1".repeat(32),RequestIdOrigin.APPLICATION_GENERATED,NOW,"nexus-hr");context.enrichTenant(UUID.randomUUID());}
        if(kind.equals("wrong-epoch")){context=new RequestTelemetryContext("1".repeat(32),RequestIdOrigin.APPLICATION_GENERATED,NOW,"nexus-hr");context.enrichTenant(TENANT);context.enrichSource(new PseudonymIdentifier(PseudonymDomain.SOURCE,"b".repeat(64),"wrong","wrong"));}
        var selected=context;
        if(kind.startsWith("wrong-")&&!kind.equals("wrong-context")){
            assertThatThrownBy(()->ingress.enroll(selected,kind.equals("wrong-scope")?null:scope(),ATTEMPT,0,TRANSPORT,"e".repeat(32),producer,opportunities())).isInstanceOf(IllegalArgumentException.class);return;
        }
        enroll(ingress,producer,context);
        switch(kind){
            case "fence"->{ingress.closeFence();assertThatThrownBy(()->IngressEvidence.observe(selected,"78d46365a8825ed58d53d016c4f31860")).hasMessage("B3_INGRESS_ADMISSION");}
            case "duplicate","token"->assertThatThrownBy(()->enroll(ingress,producer,kind.equals("duplicate")?selected:context())).hasMessage("B3_ENROLLMENT_INVALID");
            case "wrong-context"->assertThatThrownBy(()->context().attachIngressReceipt(selected.ingressReceipt())).hasMessage("B3_DUPLICATE_ENROLLMENT");
            case "journal"->assertThatThrownBy(()->IngressEvidence.observe(selected,"78d46365a8825ed58d53d016c4f31860")).hasMessage("B3_RECEIPT_UNAVAILABLE");
            default->throw new AssertionError();
        }
        assertThat(journal()).doesNotContain("\"phase\":\"INGRESS\"");
    }
    @Test void maliciousHeaderWithoutServerAdmissionHasNoResearchEffects()throws Exception{
        var context=context();var request=new MockHttpServletRequest();request.setAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE,context);request.addHeader("X-Sentinel-Correlation","e".repeat(32));
        var response=new MockHttpServletResponse();
        new RequestCorrelationFilter(mock(ClientAddressResolver.class),mock(RequestTelemetryContextFactory.class)).doFilter(request,response,(req,res)->{});
        assertThat(context.ingressReceipt()).isNull();assertThat(response.getHeader("X-Sentinel-Correlation")).isNull();assertThat(response.getHeader("X-Request-ID")).isEqualTo(context.requestId());
    }
    @Test void concurrentEnrollmentHasOneWinner()throws Exception{
        var producer=producer();var ingress=ingress(100);var count=new AtomicInteger();var errors=new AtomicInteger();var start=new CountDownLatch(1);
        Runnable task=()->{try{start.await();enroll(ingress,producer,context());count.incrementAndGet();}catch(IllegalArgumentException expected){errors.incrementAndGet();}catch(InterruptedException interrupted){Thread.currentThread().interrupt();}};
        var first=new Thread(task);var second=new Thread(task);first.start();second.start();start.countDown();first.join(5000);second.join(5000);
        assertThat(first.isAlive()||second.isAlive()).isFalse();assertThat(count.get()).isEqualTo(1);assertThat(errors.get()).isEqualTo(1);
    }
    @ParameterizedTest @ValueSource(strings={"missing","wrong","multiple"})
    void enrolledHeaderIsOnlyAJoinAndMustMatchIndependentAdmission(String kind)throws Exception{
        var producer=producer();var ingress=ingress(100);var context=context();enroll(ingress,producer,context);
        var request=new MockHttpServletRequest();request.setAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE,context);
        request.setMethod("POST");request.setRequestURI("/api/auth/login");
        if(!kind.equals("missing"))request.addHeader("X-Sentinel-Correlation",kind.equals("wrong")?"f".repeat(32):"78d46365a8825ed58d53d016c4f31860");
        if(kind.equals("multiple"))request.addHeader("X-Sentinel-Correlation","f".repeat(32));
        assertThatThrownBy(()->new RequestCorrelationFilter(mock(ClientAddressResolver.class),mock(RequestTelemetryContextFactory.class)).doFilter(request,new MockHttpServletResponse(),(req,res)->{throw new AssertionError("application reached");}))
                .isInstanceOf(IllegalStateException.class).hasMessage(kind.equals("wrong")?"B3_INGRESS_ADMISSION":"B3_CORRELATION_HEADER_AMBIGUOUS");
        assertThat(journal()).doesNotContain("\"phase\":\"INGRESS\"");
    }
    @ParameterizedTest @ValueSource(booleans={true,false})
    void httpErrorWithoutAuthAndMidRequestFenceRemainSeparate(boolean close)throws Exception{
        var producer=producer();var ingress=ingress(100);var context=context();enroll(ingress,producer,context);
        var request=new MockHttpServletRequest();request.setAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE,context);request.addHeader("X-Sentinel-Correlation","78d46365a8825ed58d53d016c4f31860");
        request.setMethod("POST");request.setRequestURI("/api/auth/login");
        new RequestCorrelationFilter(mock(ClientAddressResolver.class),mock(RequestTelemetryContextFactory.class)).doFilter(request,new MockHttpServletResponse(),(req,res)->{
            ((jakarta.servlet.http.HttpServletResponse)res).setStatus(401);
            if(close){ingress.closeFence();assertThatThrownBy(()->IngressEvidence.authReached(context)).hasMessage("B3_AUTH_ADMISSION");}
        });
        assertThat(journal()).contains("PIPELINE_RETURNED").doesNotContain("AUTH_SERVICE_REACHED","EVENT_CREATED");
        assertThat(journal()).contains("\"auth_service_reached\":\""+(close?"UNKNOWN":"NO")+"\"");
    }
    @ParameterizedTest @ValueSource(strings={"method","route","query"})
    void enrollmentCannotExpandFrozenLoginRoute(String kind)throws Exception{
        var producer=producer();var ingress=ingress(100);var context=context();enroll(ingress,producer,context);
        var request=new MockHttpServletRequest();request.setAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE,context);
        request.setMethod(kind.equals("method")?"GET":"POST");request.setRequestURI(kind.equals("route")?"/other":"/api/auth/login");
        if(kind.equals("query"))request.setQueryString("private=not-recorded");
        request.addHeader("X-Sentinel-Correlation","78d46365a8825ed58d53d016c4f31860");
        assertThatThrownBy(()->new RequestCorrelationFilter(mock(ClientAddressResolver.class),mock(RequestTelemetryContextFactory.class)).doFilter(request,new MockHttpServletResponse(),(req,res)->{throw new AssertionError("application reached");})).hasMessage("B3_INGRESS_ROUTE");
        assertThat(journal()).doesNotContain("INGRESS","not-recorded");
    }
    @Test void actualAuthenticationServiceEntryProducesOnlyObservedAuthBeforeDependencyFailure()throws Exception{
        var producer=producer();var ingress=ingress(100);var context=context();enroll(ingress,producer,context);
        var repository=mock(AuthTelemetryOutboxRepository.class);
        var durability=new AuthTelemetryDurabilityService(new AuthTelemetryPublicationProperties(true,UUID.randomUUID(),null,false,null,null,3,10),privacy(),new AuthTelemetrySourceEventFactory(MAPPER,CLOCK,privacy()),repository,CLOCK,producer);
        var auth=mock(AuthTelemetryEmitter.class);
        doAnswer(call->{durability.independently(call.getArgument(0),call.getArgument(1));return null;}).when(auth).independently(any(),any());
        var tenants=mock(io.sentinelx.nexushr.tenant.TenantRepository.class);
        var tenant=mock(io.sentinelx.nexushr.tenant.Tenant.class);when(tenant.getId()).thenReturn(TENANT);when(tenants.findByTenantKey(any())).thenReturn(Optional.of(tenant));
        var redis=mock(io.sentinelx.nexushr.response.RedisResponseEnforcement.class);
        var primary=new IllegalStateException("synthetic dependency stop");when(redis.check(any(),any())).thenThrow(primary);
        var service=new io.sentinelx.nexushr.auth.application.AuthenticationService(tenants,
            mock(io.sentinelx.nexushr.user.NexusUserRepository.class),mock(io.sentinelx.nexushr.session.TokenSessionRepository.class),
            mock(org.springframework.security.crypto.password.PasswordEncoder.class),mock(io.sentinelx.nexushr.auth.security.RefreshTokenService.class),
            mock(io.sentinelx.nexushr.auth.security.JwtTokenService.class),mock(io.sentinelx.nexushr.auth.security.TokenProperties.class),
            mock(io.sentinelx.nexushr.event.SecurityEventFactory.class),mock(io.sentinelx.nexushr.event.TransactionalSecurityEventEmitter.class),CLOCK,redis,
            mock(AuthenticationTelemetryEnricher.class),auth,mock(io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryEmitter.class));
        var request=new MockHttpServletRequest();request.setMethod("POST");request.setRequestURI("/api/auth/login");request.setAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE,context);request.addHeader("X-Sentinel-Correlation","78d46365a8825ed58d53d016c4f31860");
        begin();
        assertThatThrownBy(()->new RequestCorrelationFilter(mock(ClientAddressResolver.class),mock(RequestTelemetryContextFactory.class)).doFilter(request,new MockHttpServletResponse(),(req,res)->service.login("synthetic-tenant","synthetic-account","not-persisted",context.requestId(),"synthetic-source",context))).isSameAs(primary);
        end(TransactionSynchronization.STATUS_ROLLED_BACK);
        assertThat(journal()).contains("AUTH_SERVICE_REACHED","AUTHENTICATION_ATTEMPT","ROLLED_BACK").doesNotContain("AUTHENTICATION_SUCCESS","AUTHENTICATION_FAILURE","PIPELINE_RETURNED","not-persisted");
        verify(repository).insert(any(),eq(RUN),any(),any(),any(),any());
    }
}
