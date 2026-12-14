package io.sentinelx.nexushr.auth.telemetry.v2.http;

import static io.sentinelx.nexushr.auth.telemetry.v2.http.D1ServletSecurityTests.*;
import static org.assertj.core.api.Assertions.*;

import io.sentinelx.nexushr.auth.telemetry.v2.*;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.*;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;

/** Synthetic local keys and journals only. No Spring activation, sockets or operating authority. */
class OwnerD1RuntimeProviderTests {
    @TempDir Path temp;
    static String hash(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
    record Prepared(Path policy,String pin,Path root,Path stop,Path grant) {}
    private static final Instant PILOT_START=Instant.parse("2026-10-16T00:01:00Z");
    private static final String SECOND_TOKEN="e".repeat(32);
    Prepared prepare(String change) throws Exception {
        var key=KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var scope=scope(TENANT);
        boolean pilot=change.equals("pilot");
        if(pilot)scope=new ProducerEvidence.Scope(scope.runId(),scope.tenantId(),scope.fixtureSha256(),scope.schemaSha256(),
                scope.scopeSha256(),scope.epochs(),Set.of("b".repeat(64),"e".repeat(64)),scope.start(),PILOT_START.plusSeconds(300));
        var binding=binding(scope,pilot?PILOT_START.plusSeconds(60):NOW.plusSeconds(20));
        if(change.equals("crossTenant"))binding=binding(scope(UUID.randomUUID()),NOW.plusSeconds(20));
        if(change.equals("crossRun")) {
            var wrong=new ProducerEvidence.Scope(UUID.randomUUID(),scope.tenantId(),scope.fixtureSha256(),
                scope.schemaSha256(),scope.scopeSha256(),scope.epochs(),scope.accounts(),scope.start(),scope.end());
            binding=binding(wrong,NOW.plusSeconds(20));
        }
        if(change.equals("epoch"))binding=new D1Admission.Binding(scope,binding.attempt(),binding.index(),binding.transport(),
            binding.token(),binding.expires(),new PseudonymIdentifier(PseudonymDomain.SOURCE,"c".repeat(64),"source-v2","OTHER"),binding.account(),binding.opportunities());
        var second=new D1Admission.Binding(scope,UUID.randomUUID(),1,UUID.randomUUID(),SECOND_TOKEN,
                binding.expires(),binding.source(),identity(PseudonymDomain.ACCOUNT,"e".repeat(64)),binding.opportunities());
        Path grantPath=temp.resolve("grant.json"),policyPath=temp.resolve("policy.json"),root=temp.resolve("journal-root"),stop=temp.resolve("stop");
        var grant=new OwnerD1RuntimeProvider.Grant(OwnerD1RuntimeProvider.VERSION,
                change.equals("purpose")?"CAPTURE_READ_ONLY":OwnerD1RuntimeProvider.PURPOSE,
                "SYNTHETIC_OWNER",System.getProperty("user.name"),"synthetic-one",
                NOW.minusSeconds(1).toString(),(pilot?PILOT_START.plusSeconds(280):NOW.plusSeconds(30)).toString(),
                root.toString(),"d".repeat(64),scope,
                pilot?List.of(binding,second):change.equals("duplicate")?List.of(binding,binding):List.of(binding));
        byte[] payload=JSON.writeValueAsBytes(grant);
        var signer=Signature.getInstance("Ed25519");signer.initSign(key.getPrivate());signer.update(payload);
        byte[] signature=signer.sign();if(change.equals("signature"))signature[0]^=1;
        byte[] envelope=JSON.writeValueAsBytes(new OwnerD1RuntimeProvider.Envelope(
                Base64.getEncoder().encodeToString(payload),Base64.getEncoder().encodeToString(signature)));
        Files.write(grantPath,envelope);
        var policy=new OwnerD1RuntimeProvider.Policy(OwnerD1RuntimeProvider.VERSION,"SYNTHETIC_OWNER",
                change.equals("operator")?"NOT_THE_OWNER":System.getProperty("user.name"),
                Base64.getEncoder().encodeToString(key.getPublic().getEncoded()),grantPath.toString(),
                hash(envelope),root.toString(),stop.toString(),512,pilot?400:60);
        byte[] policyBytes=JSON.writeValueAsBytes(policy);Files.write(policyPath,policyBytes);
        return new Prepared(policyPath,change.equals("pin")?"0".repeat(64):hash(policyBytes),root,stop,grantPath);
    }
    RequestTelemetryContext context() {
        var context=new RequestTelemetryContext(UUID.randomUUID().toString().replace("-",""),
                RequestIdOrigin.APPLICATION_GENERATED,NOW,"nexus-hr");
        context.enrichSource(identity(PseudonymDomain.SOURCE,"c".repeat(64)));return context;
    }
    MockHttpServletRequest request(String token) {
        var request=new MockHttpServletRequest("POST",LOGIN);
        if(token!=null)request.addHeader("X-Sentinel-Correlation",token);return request;
    }
    @Test void localPilotAllowsOnlyTwoDistinctLoginBindingsAndNeverAttributesMe() throws Exception {
        var p=prepare("pilot");
        class PilotClock extends Clock {
            Instant now=NOW;
            public Instant instant(){return now;}
            public ZoneId getZone(){return ZoneOffset.UTC;}
            public Clock withZone(ZoneId zone){return this;}
        }
        var clock=new PilotClock();
        try(var provider=new OwnerD1RuntimeProvider(p.policy(),p.pin(),clock)) {
            provider.configureLocalPilot(PILOT_START);
            var early=context();provider.admit(request(TOKEN),early);
            assertThat(early.ingressReceipt()).isNull();
            clock.now=PILOT_START;
            var me=request(TOKEN);me.setMethod("GET");me.setRequestURI("/api/v1/auth/me");
            var wrong=context();provider.admit(me,wrong);
            assertThat(wrong.ingressReceipt()).isNull();
            var a1=context();provider.admit(request(TOKEN),a1);
            var a2=context();provider.admit(request(SECOND_TOKEN),a2);
            assertThat(a1.ingressReceipt()).isNotNull();
            assertThat(a2.ingressReceipt()).isNotNull();
            var replay=context();provider.admit(request(SECOND_TOKEN),replay);
            assertThat(replay.ingressReceipt()).isNull();
            clock.now=PILOT_START.plusSeconds(60);
            var afterD=context();provider.admit(request(TOKEN),afterD);
            assertThat(afterD.ingressReceipt()).isNull();
            clock.now=PILOT_START.plusSeconds(240);
            provider.beginLocalPilotDrain();
            assertThat(provider.localPilotIngressComplete()).isFalse();
            IngressEvidence.complete(a1,true);
            IngressEvidence.complete(a2,true);
            assertThat(provider.localPilotIngressComplete()).isTrue();
        }
    }

    @Test void signedBindingUsesExistingD1AndReplayNeverReenrolls() throws Exception {
        var p=prepare("");
        try(var provider=new OwnerD1RuntimeProvider(p.policy(),p.pin(),CLOCK)) {
            var first=context();provider.admit(request(TOKEN),first);
            assertThat(first.ingressReceipt()).isNotNull();
            assertThat(provider.producer().runFor(first,NORMAL)).isEqualTo(RUN);
            var replay=context();provider.admit(request(TOKEN),replay);
            assertThat(replay.ingressReceipt()).isNull();assertThat(replay.researchQuarantined()).isTrue();
            var ordinary=context();provider.admit(request(null),ordinary);
            assertThat(ordinary.d1Selected()).isFalse();
            assertThat(provider.producer().runFor(ordinary,NORMAL)).isEqualTo(NORMAL);
        }
        assertThatThrownBy(()->new OwnerD1RuntimeProvider(p.policy(),p.pin(),CLOCK))
                .hasMessage("D1_OWNER_ROOT_REUSE");
    }
    @ParameterizedTest @ValueSource(strings={"purpose","signature","operator","pin","duplicate","crossTenant","crossRun","epoch"})
    void missingAuthorityNeverReservesRoot(String change) throws Exception {
        var p=prepare(change);
        assertThatThrownBy(()->new OwnerD1RuntimeProvider(p.policy(),p.pin(),CLOCK))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(p.root()).doesNotExist();
    }
    @Test void missingSourceCannotBeReportedAsHealthyAndStatusFailureClosesPublication() throws Exception {
        var p=prepare("");
        try(var provider=new OwnerD1RuntimeProvider(p.policy(),p.pin(),CLOCK)) {
            assertThatThrownBy(()->new OwnerD1StatusPublisher(provider,List.of(),p.root(),CLOCK,512))
                .hasMessage("D1_REQUIRED_SOURCE_UNAVAILABLE");
            assertThat(p.root().resolve("status")).doesNotExist();
            var sources=new ArrayList<ScopedPublicationStatus>();
            for(String name:List.of("Auth","Http","Application","Database","SystemResource"))sources.add(new ScopedPublicationStatus() {
                public String detailKey(){return "datasetV2"+name+"Publication";}
                public Map<String,Object> forRun(UUID run){return ScopedPublicationStatus.counts(UUID.randomUUID(),0,0,0,0);}
            });
            new OwnerD1StatusPublisher(provider,sources,p.root(),CLOCK,512).sample();
            assertThat(provider.producer().allowPublication(RUN)).isFalse();
            var row=JSON.readTree(Files.readAllBytes(p.root().resolve("status/000001.json")));
            assertThat(row.path("healthy").asBoolean()).isFalse();
            assertThat(row.path("sourceAuthority").path("closed").asBoolean()).isTrue();
        }
    }
    @Test void expiredSourceGrantCannotBecomeCaptureOrFixtureAuthority() throws Exception {
        var p=prepare("");
        assertThatThrownBy(()->new OwnerD1RuntimeProvider(p.policy(),p.pin(),Clock.offset(CLOCK,Duration.ofSeconds(31))))
                .hasMessage("D1_OWNER_EXPIRED");
        assertThat(p.root()).doesNotExist();
    }
    @ParameterizedTest @ValueSource(strings={"stop","grant","policy"})
    void changedInputsPermanentlyCloseBothFences(String change) throws Exception {
        var p=prepare("");
        try(var provider=new OwnerD1RuntimeProvider(p.policy(),p.pin(),CLOCK)) {
            if(change.equals("stop"))Files.writeString(p.stop(),"STOP");
            else Files.writeString(change.equals("grant")?p.grant():p.policy(),"SYNTHETIC_TAMPER");
            assertThatThrownBy(provider::revalidate).isInstanceOf(IllegalArgumentException.class);
            var context=context();provider.admit(request(TOKEN),context);
            assertThat(context.ingressReceipt()).isNull();assertThat(context.researchQuarantined()).isTrue();
            assertThatThrownBy(provider::revalidate).hasMessage("D1_OWNER_STOPPED");
        }
    }
    @Test void unknownOrDuplicateHeadersNeverSelectASignedAttempt() throws Exception {
        var p=prepare("");
        try(var provider=new OwnerD1RuntimeProvider(p.policy(),p.pin(),CLOCK)) {
            var wrong=context();provider.admit(request("f".repeat(32)),wrong);
            var duplicate=request(TOKEN);duplicate.addHeader("X-Sentinel-Correlation",TOKEN);
            var ambiguous=context();provider.admit(duplicate,ambiguous);
            assertThat(wrong.ingressReceipt()).isNull();assertThat(ambiguous.ingressReceipt()).isNull();
            var valid=context();provider.admit(request(TOKEN),valid);
            assertThat(valid.ingressReceipt()).isNotNull();
        }
    }
    @Test void revocationIsRecheckedAtActualPublicationAdmissionAndNormalRunStaysSeparate() throws Exception {
        var p=prepare("");
        try(var provider=new OwnerD1RuntimeProvider(p.policy(),p.pin(),CLOCK)) {
            var context=context();provider.admit(request(TOKEN),context);
            assertThat(provider.producer().allowPublication(RUN)).isTrue();
            Files.writeString(p.stop(),"STOP");
            assertThat(provider.producer().allowPublication(RUN)).isFalse();
            assertThat(provider.producer().allowSource(context)).isFalse();
            assertThat(provider.producer().publication(RUN,"AUTH",UUID.randomUUID())).isNull();
            assertThat(provider.producer().allowPublication(NORMAL)).isTrue();
        }
    }
    @Test void realFilterConstructorUsesProviderWithoutChangingOrdinaryRequests() throws Exception {
        var p=prepare("");
        try(var provider=new OwnerD1RuntimeProvider(p.policy(),p.pin(),CLOCK)) {
            var beans=new org.springframework.beans.factory.support.DefaultListableBeanFactory();
            beans.registerSingleton("ownerD1",provider);
            var filter=new io.sentinelx.nexushr.auth.security.RequestCorrelationFilter(
                    org.mockito.Mockito.mock(io.sentinelx.nexushr.auth.telemetry.ClientAddressResolver.class),
                    org.mockito.Mockito.mock(RequestTelemetryContextFactory.class),new D1Admission(),
                    beans.getBeanProvider(OwnerD1RuntimeProvider.class));
            var context=context();var request=request(TOKEN);
            request.setAttribute(io.sentinelx.nexushr.auth.security.RequestCorrelationFilter.TELEMETRY_CONTEXT_ATTRIBUTE,context);
            filter.doFilter(request,new org.springframework.mock.web.MockHttpServletResponse(),(req,res)->{});
            assertThat(context.ingressReceipt()).isNotNull();
            assertThat(RequestTelemetryContextHolder.current()).isEmpty();
            assertThat(context.researchQuarantined()).isFalse();
        }
    }
    @Test void explicitEnableWithoutOwnerInputsFailsAndDefaultConfigurationHasNoProvider() {
        var runner=new org.springframework.boot.test.context.runner.ApplicationContextRunner()
                .withUserConfiguration(OwnerD1RuntimeConfiguration.class);
        runner.run(context->assertThat(context).doesNotHaveBean(OwnerD1RuntimeProvider.class));
        runner.withPropertyValues("sentinel.research.d1.enabled=true").run(context-> {
            assertThat(context).hasFailed();assertThat(temp.resolve("journal-root")).doesNotExist();
        });
    }
    @Test void actualSpringConfigurationPublishesCommittedScopedStatusWithoutHttp() throws Exception {
        var p=prepare("");
        var runner=new org.springframework.boot.test.context.runner.ApplicationContextRunner()
                .withUserConfiguration(OwnerD1RuntimeConfiguration.class)
                .withBean(Clock.class,()->CLOCK)
                .withPropertyValues("sentinel.research.d1.enabled=true",
                        "sentinel.research.d1.policy-path="+p.policy(),"sentinel.research.d1.policy-sha256="+p.pin());
        for(String name:List.of("Auth","Http","Application","Database","SystemResource")) {
            runner=runner.withBean("synthetic"+name,ScopedPublicationStatus.class,()->new ScopedPublicationStatus() {
                public String detailKey(){return "datasetV2"+name+"Publication";}
                public Map<String,Object> forRun(UUID run){return ScopedPublicationStatus.counts(run,0L,0L,0L,1L);}
            });
        }
        runner.run(context->{
            assertThat(context).hasNotFailed();
            var provider=context.getBean(OwnerD1RuntimeProvider.class);
            assertThat(context.getBean(ProducerEvidence.class)).isSameAs(provider.producer());
            var publisher=context.getBean(OwnerD1StatusPublisher.class);publisher.sample();
            var file=p.root().resolve("status/000001.json");var ready=p.root().resolve("status/000001.ready");
            assertThat(Files.readString(ready).strip()).isEqualTo(hash(Files.readAllBytes(file)));
            var row=JSON.readTree(Files.readAllBytes(file));
            assertThat(row.path("sourceAuthority").path("collectionRunId").asText()).isEqualTo(RUN.toString());
            assertThat(row.path("healthy").asBoolean()).isTrue();
            provider.close();publisher.sample();
            assertThat(JSON.readTree(Files.readAllBytes(p.root().resolve("status/000002.json")))
                    .path("sourceAuthority").path("closed").asBoolean()).isTrue();
            publisher.sample();assertThat(p.root().resolve("status/000003.json")).doesNotExist();
        });
    }
}
