package io.sentinelx.nexushr.auth.telemetry.v2.http;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import io.sentinelx.nexushr.auth.api.*;
import io.sentinelx.nexushr.auth.application.AuthenticationService;
import io.sentinelx.nexushr.auth.security.*;
import io.sentinelx.nexushr.auth.telemetry.ClientAddressResolver;
import io.sentinelx.nexushr.auth.telemetry.v2.*;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.*;
import io.sentinelx.nexushr.auth.telemetry.v2.publication.*;
import jakarta.servlet.*;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.AnnotationAwareOrderComparator;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.web.*;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.test.web.servlet.*;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.annotation.AnnotationTransactionAttributeSource;
import org.springframework.transaction.interceptor.TransactionInterceptor;
import org.springframework.transaction.support.*;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import tools.jackson.databind.ObjectMapper;

/** Servlet ordering is explicit: MockMvc does not apply Boot servlet registrations automatically. */
class D1ServletSecurityTests {
    static final Instant NOW = Instant.parse("2026-10-16T00:00:02Z");
    static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    static final UUID RUN = UUID.fromString("11111111-1111-4111-8111-111111111111");
    static final UUID TENANT = UUID.fromString("20000000-0000-4000-8000-000000000001");
    static final UUID NORMAL = UUID.fromString("99999999-9999-4999-8999-999999999999");
    static final String TOKEN = "78d46365a8825ed58d53d016c4f31860";
    static final String LOGIN = "/api/v1/auth/login";
    static final String BODY = "{\"tenant\":\"offline\",\"email\":\"synthetic@example.invalid\",\"password\":\"never-export-this-password\"}";
    static final ObjectMapper JSON = new ObjectMapper();
    @TempDir Path temp;

    @Configuration(proxyBeanMethods = false) @EnableWebMvc @EnableWebSecurity
    @Import(SecurityConfiguration.class)
    static class WebConfig {
        @Bean ObjectMapper objectMapper() { return JSON; }
    }

    static TelemetryV2Properties privacy() {
        return new TelemetryV2Properties(true,"test","ingress","nexus-hr",
                new TelemetryV2Properties.DomainKey("","source-v2","run-epoch-001"),
                new TelemetryV2Properties.DomainKey("","actor-v2","run-epoch-001"),
                new TelemetryV2Properties.DomainKey("","account-v2","run-epoch-001"),
                new TelemetryV2Properties.DomainKey("","instance-v2","run-epoch-001"));
    }
    static PseudonymIdentifier identity(PseudonymDomain domain, String hash) {
        return new PseudonymIdentifier(domain,hash,domain.name().toLowerCase(Locale.ROOT)+"-v2","run-epoch-001");
    }
    static ProducerEvidence.Scope scope(UUID tenant) {
        var epochs = new HashMap<String,ProducerEvidence.Epoch>();
        for(String domain:List.of("SOURCE","ACCOUNT","ACTOR","INSTANCE"))
            epochs.put(domain,new ProducerEvidence.Epoch(domain.toLowerCase(Locale.ROOT)+"-v2","run-epoch-001"));
        return new ProducerEvidence.Scope(RUN,tenant,"a".repeat(64),"b".repeat(64),"271296f5e37998ca7a5b2674bac335f41753e4646bbe9f8112c3b664b41509a7",
                epochs,
                Set.of("b".repeat(64)),NOW.minusSeconds(2),NOW.plusSeconds(58));
    }
    static Map<String,String> opportunities() {
        return Map.of("HTTP_REQUEST:HTTP_REQUEST","synthetic-request","HTTP_RESPONSE:HTTP_RESPONSE","synthetic-response",
                "AUTH:AUTHENTICATION_ATTEMPT","synthetic-attempt","AUTH:AUTHENTICATION_FAILURE","synthetic-failure");
    }
    static D1Admission.Binding binding(ProducerEvidence.Scope scope, Instant expires) {
        return new D1Admission.Binding(scope,UUID.fromString("b440a41a-50be-56b6-8a2c-bea59a6225f0"),0,
                UUID.fromString("13c30364-e012-5947-8277-237dce3c4e31"),TOKEN,expires,
                identity(PseudonymDomain.SOURCE,"c".repeat(64)),identity(PseudonymDomain.ACCOUNT,"b".repeat(64)),opportunities());
    }

    /** No connections/resources: Spring owns synchronization, suspension and callback completion. */
    static final class LocalTransactions extends AbstractPlatformTransactionManager {
        @Override protected Object doGetTransaction() { return new Object(); }
        @Override protected void doBegin(Object transaction, org.springframework.transaction.TransactionDefinition definition) {}
        @Override protected void doCommit(DefaultTransactionStatus status) {}
        @Override protected void doRollback(DefaultTransactionStatus status) {}
    }
    static <T> T transactional(T target) {
        var proxy = new ProxyFactory(target);
        proxy.setProxyTargetClass(true);
        proxy.addAdvice(new TransactionInterceptor(new LocalTransactions(),new AnnotationTransactionAttributeSource()));
        @SuppressWarnings("unchecked") T result = (T) proxy.getProxy();
        return result;
    }

    final class Harness implements AutoCloseable {
        final AnnotationConfigWebApplicationContext web = new AnnotationConfigWebApplicationContext();
        final List<String> payloads = new CopyOnWriteArrayList<>();
        final HttpTelemetryOutboxRepository httpBox = mock(HttpTelemetryOutboxRepository.class);
        final AuthTelemetryOutboxRepository authBox = mock(AuthTelemetryOutboxRepository.class);
        final io.sentinelx.nexushr.user.NexusUserRepository users = mock(io.sentinelx.nexushr.user.NexusUserRepository.class);
        final ProducerEvidence producer;
        final IngressEvidence ingress;
        final Path root;
        final MockMvc mvc;
        Harness(boolean selected, UUID tenant, Instant expires) throws Exception {
            this(selected,tenant,expires,false);
        }
        Harness(boolean selected, UUID tenant, Instant expires, boolean preResolved) throws Exception {
            this(selected,tenant,expires,preResolved,500);
        }
        Harness(boolean selected, UUID tenant, Instant expires, boolean preResolved, int b1JournalBudget) throws Exception {
            this(selected,tenant,expires,preResolved,b1JournalBudget,null);
        }
        Harness(boolean selected, UUID tenant, Instant expires, boolean preResolved, int b1JournalBudget,
                org.springframework.boot.web.servlet.FilterRegistrationBean<Filter> httpsBoundary) throws Exception {
            root = Files.createDirectory(temp.resolve(UUID.randomUUID().toString()));
            var scope = scope(tenant);
            producer = selected ? new ProducerEvidence(scope,new ProducerEvidenceJournal(root.resolve("b1"),b1JournalBudget),CLOCK) : new ProducerEvidence();
            ingress = selected ? new IngressEvidence(scope,new ProducerEvidenceJournal(root.resolve("b3"),500),CLOCK) : new IngressEvidence();
            var admission = selected ? new D1Admission(ingress,producer,binding(scope,expires),CLOCK) : new D1Admission();
            doAnswer(call -> { payloads.add(call.getArgument(4)); return null; }).when(httpBox).insert(any(),any(),any(),any(),any(),any());
            doAnswer(call -> { payloads.add(call.getArgument(4)); return null; }).when(authBox).insert(any(),any(),any(),any(),any(),any());
            var httpProperties = new HttpTelemetryProperties(true,NORMAL,false,null,null,3,10);
            var http = transactional(new HttpTelemetryDurabilityService(httpProperties,privacy(),new HttpTelemetrySourceEventFactory(JSON,privacy()),httpBox,CLOCK,producer));
            var auth = transactional(new AuthTelemetryDurabilityService(new AuthTelemetryPublicationProperties(true,NORMAL,null,false,null,null,3,10),privacy(),new AuthTelemetrySourceEventFactory(JSON,CLOCK,privacy()),authBox,CLOCK,producer));
            var addresses = mock(ClientAddressResolver.class);
            when(addresses.resolveCanonical(any())).thenReturn(Optional.empty());
            var contexts = mock(RequestTelemetryContextFactory.class);
            var contextCount = new java.util.concurrent.atomic.AtomicInteger();
            when(contexts.create(anyString(),any(),any())).thenAnswer(call -> {
                var context = new RequestTelemetryContext(contextCount.getAndIncrement()==0?"0123456789abcdef0123456789abcdef":call.getArgument(0),call.getArgument(1),NOW,"nexus-hr");
                context.enrichSource(identity(PseudonymDomain.SOURCE,"c".repeat(64)));
                if(preResolved) {
                    // Independent fixed synthetic server resolution, before D1; no deployed provider is asserted.
                    // Deliberately do not read the admission Binding or the constructor's expected tenant here.
                    context.enrichTenant(UUID.fromString("20000000-0000-4000-8000-000000000001"));
                    context.enrichAccount(new PseudonymIdentifier(PseudonymDomain.ACCOUNT,
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","account-v2","run-epoch-001"));
                }
                return context;
            });
            var tenants = mock(io.sentinelx.nexushr.tenant.TenantRepository.class);
            var tenantEntity = mock(io.sentinelx.nexushr.tenant.Tenant.class);
            when(tenantEntity.getId()).thenReturn(tenant);
            when(tenants.findByTenantKey(anyString())).thenReturn(Optional.of(tenantEntity));
            var pseudonyms = mock(TelemetryPseudonymizer.class);
            when(pseudonyms.account(eq(tenant),anyString())).thenReturn(Optional.of(identity(PseudonymDomain.ACCOUNT,"b".repeat(64))));
            var enforcement = mock(io.sentinelx.nexushr.response.RedisResponseEnforcement.class,RETURNS_DEEP_STUBS);
            when(enforcement.check(any(),any()).allowed()).thenReturn(true);
            var encoder = mock(org.springframework.security.crypto.password.PasswordEncoder.class);
            when(encoder.encode(anyString())).thenReturn("synthetic-dummy-hash");
            var service = new AuthenticationService(tenants,users,
                    mock(io.sentinelx.nexushr.session.TokenSessionRepository.class),encoder,mock(RefreshTokenService.class),mock(JwtTokenService.class),mock(TokenProperties.class),
                    mock(io.sentinelx.nexushr.event.SecurityEventFactory.class),mock(io.sentinelx.nexushr.event.TransactionalSecurityEventEmitter.class),CLOCK,
                    enforcement,new AuthenticationTelemetryEnricher(pseudonyms),new AuthTelemetryEmitter(auth),
                    mock(io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryEmitter.class));
            web.setServletContext(new MockServletContext());
            web.getEnvironment().getPropertySources().addFirst(new MapPropertySource("offline",Map.of(
                    "nexus.auth.issuer","offline","nexus.auth.audience","offline","nexus.auth.signing-secret","s".repeat(64),
                    "nexus.auth.access-token-ttl","PT5M","nexus.auth.refresh-token-ttl","PT1H")));
            web.register(WebConfig.class);
            web.addBeanFactoryPostProcessor(factory -> {
                factory.registerSingleton("authController",new AuthController(service,addresses));
                factory.registerSingleton("authExceptionHandler",new AuthExceptionHandler());
            });
            web.refresh();
            var correlation = new RequestCorrelationFilter(addresses,contexts,admission);
            var telemetry = new HttpTelemetryFilter(httpProperties,new HttpTelemetryEmitter(http),CLOCK,producer);
            web.getBeanFactory().registerSingleton("testCorrelationRegistrationTarget",correlation);
            web.getBeanFactory().registerSingleton("testTelemetryRegistrationTarget",telemetry);
            if(httpsBoundary!=null)web.getBeanFactory().registerSingleton("testHttpsBoundary",httpsBoundary);
            var initializers=new org.springframework.boot.web.servlet.ServletContextInitializerBeans(web.getBeanFactory());
            if(httpsBoundary!=null)io.sentinelx.nexushr.auth.security.F1HttpsClientConfiguration.verifyOrdering(initializers);
            var ordered = new ArrayList<Filter>();
            for(var initializer:initializers) {
                if(initializer instanceof org.springframework.boot.web.servlet.FilterRegistrationBean<?> registration
                        && registration.isEnabled())ordered.add(registration.getFilter());
            }
            assertThat(ordered).containsSubsequence(correlation,telemetry,web.getBean(FilterChainProxy.class));
            mvc = MockMvcBuilders.webAppContextSetup(web).addFilters(ordered.toArray(Filter[]::new)).build();
        }
        MvcResult login() throws Exception {
            return mvc.perform(post(LOGIN).header("X-Sentinel-Correlation",TOKEN).contentType("application/json").content(BODY))
                    .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS")).andReturn();
        }
        String journal(String name) throws Exception {
            Path directory = root.resolve(name);
            if (!Files.exists(directory)) return "";
            try (var files = Files.list(directory)) {
                var text = new StringBuilder();
                for (var file : files.sorted().toList()) text.append(Files.readString(file));
                return text.toString();
            }
        }
        @Override public void close() { web.close(); assertThat(RequestTelemetryContextHolder.current()).isEmpty(); }
    }

    @Test void actualServletAndAuthBoundarySendDistinctOpportunityAndEventIdentities() throws Exception {
        Path socket=Path.of(System.getProperty("java.io.tmpdir"),"sx-"+UUID.randomUUID()+".sock");
        try(var listener=java.nio.channels.ServerSocketChannel.open(java.net.StandardProtocolFamily.UNIX);
            var worker=Executors.newSingleThreadExecutor();
            var h=new Harness(true,TENANT,NOW.plusSeconds(10),true)) {
            listener.bind(java.net.UnixDomainSocketAddress.of(socket));
            var reports=worker.submit(()->{
                var result=new ArrayList<String[]>();
                for(int i=0;i<8;i++) {
                    try(var client=listener.accept()) {
                        var reader=new java.io.BufferedReader(java.nio.channels.Channels.newReader(
                                client,java.nio.charset.StandardCharsets.US_ASCII));
                        result.add(reader.readLine().split("\t",-1));
                        client.write(java.nio.ByteBuffer.wrap(new byte[]{'K'}));
                    }
                }
                return result;
            });
            h.producer.attachOpportunityTap(SourceOpportunityTap.connect(RUN,socket));
            try {
                h.login();
                var frames=reports.get(3,TimeUnit.SECONDS);
                assertThat(frames).hasSize(8).allMatch(f->f[0].equals(RUN.toString()));
                var opens=frames.stream().filter(f->f[3].equals("OPEN")).toList();
                var terminals=frames.stream().filter(f->f[3].equals("BOUND")).toList();
                assertThat(opens.stream().map(f->f[1])).containsExactly(
                        "HTTP_REQUEST","HTTP_RESPONSE","AUTH","AUTH");
                assertThat(terminals.stream().map(f->f[2])).containsExactlyInAnyOrderElementsOf(
                        opens.stream().map(f->f[2]).toList());
                assertThat(terminals.stream().map(f->f[5])).containsExactlyInAnyOrderElementsOf(
                        h.payloads.stream().map(payload->JSON.readTree(payload).path("event_id").asText()).toList());
            } finally {
                listener.close();
                reports.cancel(true);
            }
        } finally {
            Files.deleteIfExists(socket);
        }
    }

    @Test void disabledAdmissionIgnoresUntrustedClaimsAndPreservesActualLoginResponse() throws Exception {
        try (var h = new Harness(false,TENANT,NOW.plusSeconds(10))) {
            var result = h.mvc.perform(post(LOGIN).header("X-Sentinel-Run-ID",RUN).header("X-Sentinel-Correlation",TOKEN)
                    .contentType("application/json").content(BODY)).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS")).andReturn();
            assertThat(context(result).ingressReceipt()).isNull();
            assertThat(h.journal("b3")).isEmpty();
            assertThat(result.getResponse().getHeader("X-Sentinel-Correlation")).isNull();
        }
    }
    @Test void actualSecurityRejectsBeforeControllerButAfterHttpObservation() throws Exception {
        try (var h = new Harness(false,TENANT,NOW.plusSeconds(10))) {
            var result = h.mvc.perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.code").value("UNAUTHORIZED")).andReturn();
            assertThat(result.getResponse().getHeader("X-Request-ID")).isEqualTo(context(result).requestId());
            assertThat(h.payloads).hasSize(2).allSatisfy(payload -> assertThat(payload).doesNotContain("\"telemetry_source\":\"AUTH\""));
            verifyNoInteractions(h.authBox);
        }
    }
    @Test void invalidBearerDoesNotReachAuthButCannotVerifyCanonicalTenantBinding() throws Exception {
        try (var h = new Harness(true,TENANT,NOW.plusSeconds(10))) {
            var result=h.mvc.perform(post(LOGIN).header("X-Sentinel-Correlation",TOKEN).header("Authorization","Bearer invalid")
                    .contentType("application/json").content(BODY)).andExpect(status().isUnauthorized()).andReturn();
            // Security rejection precedes actual tenant/account enrichment. Research fallback is not canonical authority.
            assertThat(context(result).snapshot().tenantId()).isNull();
            assertThat(context(result).snapshot().accountKey()).isNull();
            assertThat(context(result).snapshot().unavailable()).containsKey("d1_admission");
            assertThat(h.journal("b3")).contains("\"phase\":\"INGRESS\"","\"phase\":\"SOURCE_UNKNOWN\"")
                    .doesNotContain("PIPELINE_RETURNED","AUTH_SERVICE_REACHED","EVENT_CREATED","OUTBOX_INSERT_RETURNED","OUTBOX_TX");
            assertThat(h.payloads).isEmpty();
            verifyNoInteractions(h.authBox);
            verifyNoInteractions(h.users);
            verify(h.httpBox,never()).insert(any(),any(),any(),any(),any(),any());
            assertThat(RequestTelemetryContextHolder.current()).isEmpty();
        }
    }
    @Test void exhaustedB1IngressTransactionJournalPreventsAllResearchOutboxInserts() throws Exception {
        try(var h=new Harness(true,TENANT,NOW.plusSeconds(10),false,1)) {
            var result=h.login();
            assertThat(h.journal("b1")).contains("HTTP_INGRESS").doesNotContain("CREATED");
            assertThat(h.producer.uncertain()).isTrue();
            assertThat(context(result).snapshot().unavailable()).containsKey("d1_admission");
            assertThat(h.payloads).isEmpty();
            verify(h.authBox,never()).insert(any(),any(),any(),any(),any(),any());
            verify(h.httpBox,never()).insert(any(),any(),any(),any(),any(),any());
            assertThat(RequestTelemetryContextHolder.current()).isEmpty();
        }
    }
    @Test void realInvalidLoginRetainsOriginalSourceBytesAndTransactionsAndExportsFreshFixture() throws Exception {
        try (var h = new Harness(true,TENANT,NOW.plusSeconds(10))) {
            var result = h.login();
            assertThat(h.payloads).hasSize(4);
            // Capture the source-owned receipt directly before inspecting either producer journal.
            Object observedIngress=org.springframework.test.util.ReflectionTestUtils.getField(context(result).ingressReceipt(),"ingress");
            assertThat(observedIngress).isInstanceOf(UUID.class);
            String b1 = h.journal("b1"), b3 = h.journal("b3");
            assertThat(b3).contains("INGRESS","AUTH_SERVICE_REACHED","AUTHENTICATION_ATTEMPT","AUTHENTICATION_FAILURE","COMMITTED","\"auth_service_reached\":\"YES\"");
            Set<String> ids = new HashSet<>();
            for (String payload : h.payloads) {
                var event = JSON.readTree(payload);
                String id = event.path("event_id").asText();
                assertThat(ids.add(id)).isTrue();
                String hash = HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(payload.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
                assertThat(b1).contains(id,hash); assertThat(b3).contains(id,hash);
                assertThat(event.path("correlation").path("request_id").asText()).isEqualTo(context(result).requestId());
            }
            assertThat(b1+b3+String.join("",h.payloads)).doesNotContain("never-export-this-password","Bearer invalid","synthetic@example.invalid");
            Path export = Path.of("build/d1-offline-fixtures",UUID.randomUUID().toString()).toAbsolutePath();
            Files.createDirectories(export);
            Files.writeString(export.resolve("b1.jsonl"),b1,StandardOpenOption.CREATE_NEW);
            Files.writeString(export.resolve("b3.jsonl"),b3,StandardOpenOption.CREATE_NEW);
            for (String name : List.of("b1","b3")) {
                Files.createDirectory(export.resolve(name));
                try (var files = Files.list(h.root.resolve(name))) {
                    for (var file : files.toList()) Files.copy(file,export.resolve(name).resolve(file.getFileName()));
                }
            }
            Files.writeString(export.resolve("source-events.json"),JSON.writeValueAsString(h.payloads),StandardOpenOption.CREATE_NEW);
            Files.writeString(export.resolve("metadata.json"),JSON.writeValueAsString(Map.of(
                    "schema_version","f1-d1-offline-fixture-v1","scenario","admitted-auth-yes","route",LOGIN,
                    "filter_class",RequestCorrelationFilter.class.getName(),"admission_class",D1Admission.class.getName(),
                    "auth_service_reached","YES","request_id",context(result).requestId(),"origin","SYNTHETIC",
                    "event_time",NOW.toString(),"authority","EXTERNALLY_UNVERIFIED")),StandardOpenOption.CREATE_NEW);
            Files.writeString(export.resolve("scope.json"),JSON.writeValueAsString(scope(TENANT)),StandardOpenOption.CREATE_NEW);
            Files.writeString(export.resolve("classification.txt"),"SYNTHETIC OFFLINE; EXTERNALLY_UNVERIFIED; NOT_RUNTIME_QUALIFIED\n",StandardOpenOption.CREATE_NEW);
            // Separate local observer: request context and original outbox arguments, never journal-derived anchors.
            Path observer=Path.of("build/d1-offline-observers",UUID.randomUUID().toString()).toAbsolutePath();
            Files.createDirectories(observer);
            var observed=context(result).snapshot();
            var witness=JSON.createObjectNode();
            witness.put("schema_version","f1-d1-synthetic-observer-v1");
            witness.put("origin","SYNTHETIC");
            witness.put("request_id",observed.requestId());
            witness.put("account_key",observed.accountKey().value());
            witness.put("source_id",observed.sourceId().value());
            witness.put("dispatch_time","2026-10-16T00:00:00.000000Z");
            witness.put("auth_service_reached","YES");
            // Observe the actual receipt object separately from serialized server journals; no replacement UUID.
            witness.put("ingress_id",observedIngress.toString());
            witness.put("ingress_observation","ACTUAL_RECEIPT_OBJECT_TEST_OBSERVER");
            witness.put("custody","UNVERIFIED");
            Files.writeString(observer.resolve("observer.json"),JSON.writeValueAsString(witness),StandardOpenOption.CREATE_NEW);
            Files.writeString(observer.resolve("source-events.json"),JSON.writeValueAsString(h.payloads),StandardOpenOption.CREATE_NEW);
            System.out.println("D1_OBSERVER_FIXTURE="+observer);
            System.out.println("D1_OFFLINE_FIXTURE="+export);
        }
    }
    @Test void independentlyPreResolvedSyntheticContextAllowsActualSecurityAuthNoReceipt() throws Exception {
        try(var h=new Harness(true,TENANT,NOW.plusSeconds(10),true)) {
            var result=h.mvc.perform(post(LOGIN).header("X-Sentinel-Correlation",TOKEN).header("Authorization","Bearer invalid")
                    .contentType("application/json").content(BODY)).andExpect(status().isUnauthorized()).andReturn();
            var observed=context(result).snapshot();
            Object ingressId=org.springframework.test.util.ReflectionTestUtils.getField(context(result).ingressReceipt(),"ingress");
            assertThat(ingressId).isInstanceOf(UUID.class);
            assertThat(observed.tenantId()).isEqualTo(TENANT);
            assertThat(observed.unavailable()).doesNotContainKey("d1_admission");
            verifyNoInteractions(h.authBox);verifyNoInteractions(h.users);
            assertThat(h.payloads).hasSize(2);
            String b1=h.journal("b1"),b3=h.journal("b3");
            assertThat(b3).contains("PIPELINE_RETURNED","\"auth_service_reached\":\"NO\"","COMMITTED")
                    .doesNotContain("SOURCE_UNKNOWN","AUTH_SERVICE_REACHED","AUTHENTICATION_ATTEMPT");
            Set<String> ids=new HashSet<>();
            for(String payload:h.payloads) {
                var event=JSON.readTree(payload);
                String id=event.path("event_id").asText();
                assertThat(ids.add(id)).isTrue();
                assertThat(event.path("telemetry_source").asText()).isIn("HTTP_REQUEST","HTTP_RESPONSE");
                assertThat(event.path("correlation").path("tenant_id").asText()).isEqualTo(observed.tenantId().toString());
                assertThat(event.path("correlation").path("account_key").asText()).isEqualTo(observed.accountKey().value());
                String hash=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(payload.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
                assertThat(b1).contains(id,hash);assertThat(b3).contains(id,hash);
            }
            Path export=Path.of("build/d1-auth-no-fixtures",UUID.randomUUID().toString()).toAbsolutePath();
            Path observer=Path.of("build/d1-auth-no-observers",UUID.randomUUID().toString()).toAbsolutePath();
            Files.createDirectories(export);Files.createDirectories(observer);
            for(String name:List.of("b1","b3")) {
                Files.createDirectory(export.resolve(name));
                try(var files=Files.list(h.root.resolve(name))) {
                    for(var file:files.toList())Files.copy(file,export.resolve(name).resolve(file.getFileName()));
                }
            }
            var metadata=JSON.createObjectNode();
            metadata.put("schema_version","f1-d1-offline-fixture-v1");metadata.put("scenario","admitted-auth-no");
            metadata.put("route",LOGIN);metadata.put("filter_class",RequestCorrelationFilter.class.getName());
            metadata.put("admission_class",D1Admission.class.getName());metadata.put("auth_service_reached","NO");
            metadata.put("request_id",observed.requestId());metadata.put("origin","SYNTHETIC");
            metadata.put("event_time",NOW.toString());metadata.put("authority","EXTERNALLY_UNVERIFIED");
            metadata.put("pre_resolution_assumption","FIXED_SYNTHETIC_SERVER_CONTEXT_BEFORE_ADMISSION_NO_DEPLOYED_PROVIDER");
            Files.writeString(export.resolve("metadata.json"),JSON.writeValueAsString(metadata),StandardOpenOption.CREATE_NEW);
            Files.writeString(export.resolve("source-events.json"),JSON.writeValueAsString(h.payloads),StandardOpenOption.CREATE_NEW);
            Files.writeString(export.resolve("scope.json"),JSON.writeValueAsString(scope(TENANT)),StandardOpenOption.CREATE_NEW);
            Files.writeString(export.resolve("classification.txt"),"SYNTHETIC server pre-resolution assumption; no deployed provider; EXTERNALLY_UNVERIFIED; NOT_RUNTIME_QUALIFIED\n",StandardOpenOption.CREATE_NEW);
            var witness=JSON.createObjectNode();
            witness.put("schema_version","f1-d1-synthetic-observer-v1");witness.put("origin","SYNTHETIC");
            witness.put("request_id",observed.requestId());witness.put("account_key",observed.accountKey().value());
            witness.put("source_id",observed.sourceId().value());witness.put("ingress_id",ingressId.toString());
            witness.put("dispatch_time","2026-10-16T00:00:00.000000Z");witness.put("auth_service_reached","NO");
            witness.put("ingress_observation","ACTUAL_RECEIPT_OBJECT_TEST_OBSERVER");witness.put("custody","UNVERIFIED");
            witness.put("pre_resolution_assumption","FIXED_SYNTHETIC_SERVER_CONTEXT_BEFORE_ADMISSION_NO_DEPLOYED_PROVIDER");
            Files.writeString(observer.resolve("observer.json"),JSON.writeValueAsString(witness),StandardOpenOption.CREATE_NEW);
            Files.writeString(observer.resolve("source-events.json"),JSON.writeValueAsString(h.payloads),StandardOpenOption.CREATE_NEW);
            System.out.println("D1_AUTH_NO_OBSERVER_FIXTURE="+observer);
            System.out.println("D1_AUTH_NO_FIXTURE="+export);
            assertThat(RequestTelemetryContextHolder.current()).isEmpty();
        }
    }
    @ParameterizedTest @ValueSource(strings={"missing","wrong","duplicate","run","query","expired"})
    void rejectedEnrollmentPreservesApplicationResponse(String kind) throws Exception {
        try (var h = new Harness(true,TENANT,kind.equals("expired")?NOW:NOW.plusSeconds(10))) {
            var request = post(LOGIN).contentType("application/json").content(BODY);
            if (!kind.equals("missing")) request.header("X-Sentinel-Correlation",kind.equals("wrong")?"f".repeat(32):TOKEN);
            if (kind.equals("duplicate")) request.header("X-Sentinel-Correlation",TOKEN);
            if (kind.equals("run")) request.header("X-Sentinel-Run-ID",RUN);
            if (kind.equals("query")) request.queryParam("claim","untrusted");
            var result = h.mvc.perform(request).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS")).andReturn();
            assertThat(context(result).snapshot().unavailable()).containsKey("d1_admission");
            assertThat(h.journal("b3")).doesNotContain("\"phase\":\"INGRESS\"");
        }
    }
    @Test void replayCannotCreateSecondIngressOrLeakThreadContext() throws Exception {
        try (var h = new Harness(true,TENANT,NOW.plusSeconds(10))) {
            var first = h.login(); var second = h.login();
            assertThat(context(first).requestId()).isNotEqualTo(context(second).requestId());
            assertThat(context(second).snapshot().unavailable()).containsKey("d1_admission");
            assertThat(h.journal("b3").split("\"phase\":\"INGRESS\"",-1)).hasSize(2);
            assertThat(RequestTelemetryContextHolder.current()).isEmpty();
        }
    }
    @Test void actualControllerServiceExceptionPreservesObservedAuthAndDoesNotInventFailureEvent() throws Exception {
        try(var h=new Harness(true,TENANT,NOW.plusSeconds(10))) {
            when(h.users.findByTenantIdAndNormalizedEmail(any(),any())).thenThrow(new IllegalStateException("synthetic dependency exception"));
            assertThatThrownBy(()->h.mvc.perform(post(LOGIN).header("X-Sentinel-Correlation",TOKEN)
                    .contentType("application/json").content(BODY))).hasRootCauseInstanceOf(IllegalStateException.class);
            String journal=h.journal("b3");
            assertThat(journal).contains("AUTH_SERVICE_REACHED","AUTHENTICATION_ATTEMPT","SOURCE_UNKNOWN").doesNotContain("AUTHENTICATION_FAILURE","PIPELINE_RETURNED");
            assertThat(RequestTelemetryContextHolder.current()).isEmpty();
        }
    }
    static RequestTelemetryContext context(MvcResult result) {
        return (RequestTelemetryContext) result.getRequest().getAttribute(RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE);
    }
}
