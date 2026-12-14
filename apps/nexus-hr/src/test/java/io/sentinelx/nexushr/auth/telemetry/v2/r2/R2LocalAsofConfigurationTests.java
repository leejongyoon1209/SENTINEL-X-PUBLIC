package io.sentinelx.nexushr.auth.telemetry.v2.r2;

import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.database.DatabaseTelemetryProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.*;
import io.sentinelx.nexushr.auth.telemetry.v2.http.HttpTelemetryProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.publication.AuthTelemetryPublicationProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.resource.SystemResourceTelemetryProperties;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.mock.env.MockEnvironment;
import tools.jackson.databind.ObjectMapper;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

/** Synthetic in-process bindings only; no key issuance, services, sockets or operating approval. */
class R2LocalAsofConfigurationTests {
    @TempDir Path temp;
    static final UUID RUN = UUID.fromString("40000000-0000-4000-8000-000000000001");
    static final UUID NORMAL = UUID.fromString("40000000-0000-4000-8000-000000000002");
    static final UUID TENANT = UUID.fromString("40000000-0000-4000-8000-000000000003");
    static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-09T00:00:10Z"), ZoneOffset.UTC);
    static final List<String> SOURCES = List.of("AUTH", "HTTP_REQUEST", "HTTP_RESPONSE",
            "APPLICATION", "DATABASE", "SYSTEM_RESOURCE");

    R2LocalAsofProperties settings() {
        return new R2LocalAsofProperties(true, temp.resolve("facts"), "d".repeat(64),
                UUID.fromString("40000000-0000-4000-8000-000000000004"), "synthetic-writer",
                "synthetic-clock", "synthetic-resource", 100, Instant.parse("2026-11-09T00:01:00Z"));
    }
    static TelemetryV2Properties telemetry() {
        var key = new TelemetryV2Properties.DomainKey(null, "synthetic-v1", "synthetic-epoch");
        return new TelemetryV2Properties(true, "synthetic", "synthetic-ingress", "nexus-hr", key,key,key,key);
    }
    static ProducerEvidence.Scope scope() {
        Map<String, ProducerEvidence.Epoch> epochs = new HashMap<>();
        for (String domain : List.of("SOURCE","ACTOR","ACCOUNT","INSTANCE"))
            epochs.put(domain, new ProducerEvidence.Epoch("synthetic-v1", "synthetic-epoch"));
        return new ProducerEvidence.Scope(RUN,TENANT,"a".repeat(64),"b".repeat(64),"c".repeat(64),
                epochs,Set.of(),CLOCK.instant().minusSeconds(10),CLOCK.instant().plusSeconds(60));
    }
    static AuthTelemetryPublicationProperties auth() {
        return new AuthTelemetryPublicationProperties(true,NORMAL,null,true,null,null,0,0);
    }
    static HttpTelemetryProperties http() {
        return new HttpTelemetryProperties(true,NORMAL,true,null,null,0,0);
    }
    static ApplicationTelemetryProperties application() {
        return new ApplicationTelemetryProperties(true,NORMAL,null,true,null,null,0,0);
    }
    static DatabaseTelemetryProperties database() {
        return new DatabaseTelemetryProperties(true,NORMAL,null,true,null,null,0,0);
    }
    static SystemResourceTelemetryProperties resource(Duration interval) {
        return new SystemResourceTelemetryProperties(true,RUN,null,true,interval,"synthetic-instance",
                null,null,null,0,0);
    }
    static DefaultListableBeanFactory clocks() {
        var beans = new DefaultListableBeanFactory(); beans.registerSingleton("clock", CLOCK); return beans;
    }
    ProducerEvidence producer() throws Exception {
        return new ProducerEvidence(scope(),new ProducerEvidenceJournal(temp.resolve("native"),100),CLOCK);
    }
    OwnerD1RuntimeProvider owner(ProducerEvidence producer) {
        var owner = mock(OwnerD1RuntimeProvider.class);
        when(owner.scope()).thenReturn(scope()); when(owner.producer()).thenReturn(producer); return owner;
    }
    void attach(OwnerD1RuntimeProvider owner, ProducerEvidence producer, TelemetryV2Properties telemetry,
            SystemResourceTelemetryProperties resource, boolean local) throws Exception {
        var lifecycle = new LocalSourceLifecycle(producer,auth(),http(),application(),database(),resource);
        new R2LocalAsofConfiguration().r2ProducerFacts(settings(),owner,producer,
                clocks().getBeanProvider(Clock.class),lifecycle,new MockEnvironment().withProperty(
                    "nexus.telemetry-v2.system-resource-publication.local-evidence-scheduler",Boolean.toString(local)),
                telemetry,auth(),http(),application(),database(),resource);
    }

    @Test void producerCheckpointUsesActualClockAndSealRequiresLocalFence() throws Exception {
        class TestClock extends Clock {
            Instant now=CLOCK.instant();
            public Instant instant(){return now;}
            public ZoneId getZone(){return ZoneOffset.UTC;}
            public Clock withZone(ZoneId zone){return this;}
        }
        var clock=new TestClock();
        var p=new ProducerEvidence(scope(),new ProducerEvidenceJournal(temp.resolve("native"),100),clock);
        var epochs=new java.util.TreeMap<String,String>();
        scope().epochs().forEach((key,value)->epochs.put(key,value.keyVersion()+":"+value.keyEpoch()));
        var facts=temp.resolve("checkpoint-facts");
        p.observeLocal(new io.sentinelx.research.localasof.LocalEvidenceJournal(facts,clock,
                new io.sentinelx.research.localasof.LocalEvidenceJournal.Binding("PRODUCER",RUN.toString(),
                        TENANT.toString(),scope().scopeSha256(),UUID.randomUUID().toString(),"writer","clock","nexus-hr",epochs),100));
        var d=clock.now.plusSeconds(10);
        clock.now=d.minusNanos(1000);p.localCheckpoint();
        clock.now=d.plusNanos(1);p.localCheckpoint();
        var json=new tools.jackson.databind.ObjectMapper();
        try(var files=java.nio.file.Files.list(facts)) {
            var checkpoints=files.sorted().map(path->json.readTree(path.toFile()))
                    .filter(row->row.path("kind").asText().equals("CHECKPOINT")).toList();
            assertThat(checkpoints).hasSize(2);
            assertThat(Instant.parse(checkpoints.getFirst().path("known_at").asText())).isBefore(d);
            assertThat(Instant.parse(checkpoints.getLast().path("known_at").asText())).isAfter(d);
        }
        assertThatThrownBy(p::sealLocalAfterDrain).hasMessage("R2_PRODUCER_DRAIN_UNCONFIRMED");
        assertThat(p.fence()).isTrue();
        p.sealLocalAfterDrain();
        assertThat(facts.resolve("seal.json")).exists();
    }

    @Test void profileAndFlagAreIndependentAndMissingProviderFailsClosed() {
        var runner = new ApplicationContextRunner().withUserConfiguration(R2LocalAsofConfiguration.class);
        runner.run(c -> assertThat(c).doesNotHaveBean("r2ProducerFacts"));
        runner.withPropertyValues("sentinel.research.r2.local-asof.enabled=true")
                .run(c -> assertThat(c).doesNotHaveBean("r2ProducerFacts"));
        runner.withPropertyValues("spring.profiles.active=r2-local-asof")
                .run(c -> assertThat(c).doesNotHaveBean("r2ProducerFacts"));
        runner.withPropertyValues("spring.profiles.active=r2-local-asof",
                "sentinel.research.r2.local-asof.enabled=true").run(c -> assertThat(c).hasFailed());
        assertThat(temp.resolve("facts")).doesNotExist();
    }
    @Test void approvedPolicyPinIsRequiredExternalInput() {
        var s = settings();
        for (String pin : Arrays.asList(null,"","NOT_AN_APPROVED_PIN"))
            assertThatThrownBy(() -> new R2LocalAsofProperties(true,s.producerFactsRoot(),pin,s.bootId(),
                    s.writerId(),s.clockId(),s.scheduleId(),s.rowLimit(),s.pilotStart()))
                    .hasMessage("R2_LOCAL_CONFIGURATION_REQUIRED");
        assertThat(temp.resolve("facts")).doesNotExist();
    }
    @Test void revokedOwnerDoesNotReserveSidecarRoot() throws Exception {
        var producer = producer(); var owner = owner(producer);
        doThrow(new IllegalArgumentException("D1_OWNER_STOPPED")).when(owner).revalidate();
        assertThatThrownBy(() -> attach(owner,producer,telemetry(),resource(Duration.ofSeconds(10)),true))
                .hasMessage("D1_OWNER_STOPPED");
        assertThat(temp.resolve("facts")).doesNotExist();
    }
    @Test void disabledDefaultProducerCannotReplaceOwnerSingleton() throws Exception {
        var owner = owner(producer());
        assertThatThrownBy(() -> attach(owner,new ProducerEvidence(),telemetry(),resource(Duration.ofSeconds(10)),true))
                .hasMessage("R2_OWNER_PRODUCER_REQUIRED");
        assertThat(temp.resolve("facts")).doesNotExist();
    }
    @Test void localModeAndTenSecondCadenceAreMandatory() throws Exception {
        var producer = producer(); var owner = owner(producer);
        assertThatThrownBy(() -> attach(owner,producer,telemetry(),resource(Duration.ofSeconds(5)),true))
                .hasMessage("R2_LOCAL_RESOURCE_CONFIGURATION_REQUIRED");
        assertThatThrownBy(() -> attach(owner,producer,telemetry(),resource(Duration.ofSeconds(10)),false))
                .hasMessage("R2_LOCAL_RESOURCE_CONFIGURATION_REQUIRED");
        assertThat(temp.resolve("facts")).doesNotExist();
    }
    @Test void configuredEpochMismatchDoesNotReserveSidecarRoot() throws Exception {
        var producer = producer(); var owner = owner(producer); var t = telemetry();
        var wrong = new TelemetryV2Properties(true,t.environment(),t.sourceBoundaryId(),t.serviceId(),
                new TelemetryV2Properties.DomainKey(null,"other","epoch"),t.actor(),t.account(),t.instance());
        assertThatThrownBy(() -> attach(owner,producer,wrong,resource(Duration.ofSeconds(10)),true))
                .hasMessage("R2_PRODUCER_EPOCH_MISMATCH");
        assertThat(temp.resolve("facts")).doesNotExist();
    }
    @Test void actualSingletonTapAndExistingLifecycleCoverAllSixSourcesWithoutTenantBroadcast() throws Exception {
        var producer = producer(); var owner = owner(producer); var resource = resource(Duration.ofSeconds(10));
        attach(owner,producer,telemetry(),resource,true);
        new LocalSourceLifecycle(producer,auth(),http(),application(),database(),resource).ready();
        for (String source : SOURCES)
            producer.sourceObservation(source,source.equals("SYSTEM_RESOURCE")?"SERVICE":"TENANT",
                    "ACTIVATED",null,null,null);
        var activated = new HashSet<String>(); var nativeSources = new HashSet<String>();
        var json = new ObjectMapper();
        try (var files = Files.list(temp.resolve("facts"))) {
            for (var path : files.toList()) {
                var row = json.readTree(Files.readAllBytes(path));
                if (row.path("kind").asText().equals("ACTIVATED")) activated.add(row.path("source").asText());
                if (row.path("kind").asText().equals("NATIVE")) {
                    var original = json.readTree(Base64.getDecoder().decode(row.path("data").path("original_base64").asText()));
                    nativeSources.add(original.path("telemetry_source").asText());
                    if (original.path("telemetry_source").asText().equals("SYSTEM_RESOURCE")) {
                        assertThat(original.path("view").asText()).isEqualTo("SERVICE");
                        assertThat(original.path("tenant_id").isNull()).isTrue();
                    }
                }
            }
        }
        assertThat(activated).containsExactlyInAnyOrderElementsOf(SOURCES);
        assertThat(nativeSources).containsExactlyInAnyOrderElementsOf(SOURCES);
        verify(owner).revalidate();
        assertThatThrownBy(() -> attach(owner,producer,telemetry(),resource,true))
                .isInstanceOf(FileAlreadyExistsException.class);
    }
}
