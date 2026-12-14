package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import io.sentinelx.nexushr.auth.telemetry.v2.*;
import io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.database.DatabaseTelemetryProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.*;
import io.sentinelx.nexushr.auth.telemetry.v2.http.HttpTelemetryProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.publication.AuthTelemetryPublicationProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.r2.R2LocalAsofConfiguration;
import java.nio.file.Path;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.annotation.Order;
import org.springframework.scheduling.TaskScheduler;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

/** Authoring only until the parent resource gate permits offline execution. */
class R2LocalResourceConfigurationTests {
    @TempDir Path temp;

    @Test void importedAndScannedConfigurationSelectOnePrivateSchedulerAndNoDefaultTask() throws Exception {
        UUID run = UUID.randomUUID(), normal = UUID.randomUUID();
        Clock clock = Clock.fixed(Instant.parse("2026-11-09T00:00:10Z"),ZoneOffset.UTC);
        var key = new TelemetryV2Properties.DomainKey(null,"synthetic-v1","synthetic-epoch");
        var telemetry = new TelemetryV2Properties(true,"synthetic","synthetic-ingress","nexus-hr",key,key,key,key);
        var epochs = new HashMap<String,ProducerEvidence.Epoch>();
        for (String domain : List.of("SOURCE","ACTOR","ACCOUNT","INSTANCE"))
            epochs.put(domain,new ProducerEvidence.Epoch(key.version(),key.epoch()));
        var scope = new ProducerEvidence.Scope(run,UUID.randomUUID(),"a".repeat(64),"b".repeat(64),
                "c".repeat(64),epochs,Set.of(),clock.instant().minusSeconds(10),clock.instant().plusSeconds(60));
        var producer = new ProducerEvidence(scope,new ProducerEvidenceJournal(temp.resolve("native"),100),clock);
        var owner = mock(OwnerD1RuntimeProvider.class);
        when(owner.scope()).thenReturn(scope); when(owner.producer()).thenReturn(producer);
        var sampler = mock(SystemResourceSampler.class);
        when(sampler.interval()).thenReturn(Duration.ofSeconds(10)); when(sampler.sourceEvidence()).thenReturn(producer);
        var pseudonymizer = mock(TelemetryPseudonymizer.class);
        when(pseudonymizer.instance("synthetic-instance")).thenReturn(Optional.of(
                new PseudonymIdentifier(PseudonymDomain.INSTANCE,"e".repeat(64),key.version(),key.epoch())));
        var auth = new AuthTelemetryPublicationProperties(true,normal,null,true,null,null,0,0);
        var http = new HttpTelemetryProperties(true,normal,true,null,null,0,0);
        var app = new ApplicationTelemetryProperties(true,normal,null,true,null,null,0,0);
        var db = new DatabaseTelemetryProperties(true,normal,null,true,null,null,0,0);
        var resource = new SystemResourceTelemetryProperties(true,run,null,true,Duration.ofSeconds(10),
                "synthetic-instance",null,null,null,0,0);
        var runner=new ApplicationContextRunner();
        for(String source:List.of("Auth","Http","Application","Database","SystemResource")) {
            runner=runner.withBean("test"+source+"Publication",ScopedPublicationStatus.class,()->new ScopedPublicationStatus(){
                public String detailKey(){return "datasetV2"+source+"Publication";}
                public Map<String,Object> forRun(UUID id){throw new AssertionError("outbox must not run during registration");}
            });
        }
        runner.withUserConfiguration(R2LocalAsofConfiguration.class,R2LocalResourceConfiguration.class,
                        DefaultSystemResourceSchedule.class)
                .withBean(Clock.class,() -> clock).withBean(ProducerEvidence.class,() -> producer)
                .withBean(OwnerD1RuntimeProvider.class,() -> owner)
                .withBean(SystemResourceSampler.class,() -> sampler)
                .withBean(TelemetryPseudonymizer.class,() -> pseudonymizer)
                .withBean(TelemetryV2Properties.class,() -> telemetry)
                .withBean(AuthTelemetryPublicationProperties.class,() -> auth)
                .withBean(HttpTelemetryProperties.class,() -> http)
                .withBean(ApplicationTelemetryProperties.class,() -> app)
                .withBean(DatabaseTelemetryProperties.class,() -> db)
                .withBean(SystemResourceTelemetryProperties.class,() -> resource)
                .withBean(LocalSourceLifecycle.class,() -> new LocalSourceLifecycle(producer,auth,http,app,db,resource))
                .withPropertyValues("spring.profiles.active=r2-local-asof",
                        "sentinel.research.r2.local-asof.enabled=true",
                        "sentinel.research.r2.local-asof.producer-facts-root="+temp.resolve("facts"),
                        "sentinel.research.r2.local-asof.approved-policy-sha256="+"d".repeat(64),
                        "sentinel.research.r2.local-asof.boot-id="+UUID.randomUUID(),
                        "sentinel.research.r2.local-asof.writer-id=synthetic-writer",
                        "sentinel.research.r2.local-asof.clock-id=synthetic-clock",
                        "sentinel.research.r2.local-asof.schedule-id=synthetic-resource",
                        "sentinel.research.r2.local-asof.row-limit=100",
                        "sentinel.research.r2.local-asof.pilot-start=2026-11-09T00:01:00Z",
                        "nexus.telemetry-v2.system-resource-publication.enabled=true",
                        "nexus.telemetry-v2.system-resource-publication.local-evidence-scheduler=true")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(R2LocalResourceConfiguration.Runtime.class);
                    assertThat(context).doesNotHaveBean(DefaultSystemResourceSchedule.class);
                    assertThat(context).doesNotHaveBean(TaskScheduler.class);
                    assertThat(context.getBean(ProducerEvidence.class)).isSameAs(owner.producer());
                    // Refresh alone must not start or sample; ApplicationReady owns startup.
                    verify(sampler,times(1)).claimLocalScheduler(any(Runnable.class));
                    verify(sampler,times(1)).registerLocalReadyCallback(any(Runnable.class));
                    verify(sampler,never()).sampleLocally(any());
                });
    }

    @Test void defaultReadyListenersRetainTheirOriginalUnorderedRegistration() throws Exception {
        assertThat(SystemResourceSampler.class.getDeclaredMethod("ready").getAnnotation(Order.class)).isNull();
        assertThat(LocalSourceLifecycle.class.getDeclaredMethod("ready").getAnnotation(Order.class)).isNull();
    }

    @Test void bothCallbacksAreRequiredInEitherOrderAndRegistrationStartsOnlyOnce() throws Exception {
        for (boolean samplerFirst : List.of(true,false)) {
            var schedule = mock(LocalResourceSchedule.class);
            var owner = mock(OwnerD1RuntimeProvider.class);
            try (var runtime = new R2LocalResourceConfiguration.Runtime(schedule,owner)) {
                Runnable first = samplerFirst ? runtime::samplerReady : runtime::lifecycleReady;
                Runnable second = samplerFirst ? runtime::lifecycleReady : runtime::samplerReady;
                first.run();
                verify(owner,never()).revalidate(); verify(schedule,never()).start(any());
                second.run();
                verify(owner,times(1)).revalidate(); verify(schedule,times(1)).start(any());
                assertThatThrownBy(first::run).hasMessage("R2_LOCAL_SCHEDULER_SINGLE_USE");
                verify(schedule,times(1)).start(any());
            }
        }
    }

    @Test void realReadyMethodsInvokeCallbacksOnlyAfterTheirExistingActivationWork() {
        var evidence = mock(ProducerEvidence.class);
        var callback = mock(Runnable.class);
        var resource = new SystemResourceTelemetryProperties(true,UUID.randomUUID(),null,true,
                Duration.ofSeconds(10),"synthetic-instance",null,null,null,0,0);
        var sampler = new SystemResourceSampler(mock(ResourceMeasurementProvider.class),
                mock(SystemResourceTelemetryDurabilityService.class),resource,
                mock(SystemResourceSamplerEvidence.class),Clock.systemUTC(),evidence);
        sampler.claimLocalScheduler(() -> {});
        sampler.registerLocalReadyCallback(callback);
        sampler.ready();
        var ordered = inOrder(evidence,callback);
        ordered.verify(evidence).sourceObservation("SYSTEM_RESOURCE","SERVICE","ACTIVATED",null,null,null);
        ordered.verify(callback).run();
        assertThatThrownBy(() -> sampler.registerLocalReadyCallback(callback))
                .hasMessage("R2_SAMPLER_READY_REGISTRATION");

        var lifecycleCallback = mock(Runnable.class);
        UUID normal = UUID.randomUUID();
        var lifecycle = new LocalSourceLifecycle(evidence,
                new AuthTelemetryPublicationProperties(true,normal,null,true,null,null,0,0),
                new HttpTelemetryProperties(true,normal,true,null,null,0,0),
                new ApplicationTelemetryProperties(true,normal,null,true,null,null,0,0),
                new DatabaseTelemetryProperties(true,normal,null,true,null,null,0,0),resource);
        lifecycle.registerLocalReadyCallback(lifecycleCallback);
        lifecycle.ready();
        var lifecycleOrder = inOrder(evidence,lifecycleCallback);
        for (String source : List.of("AUTH","HTTP_REQUEST","HTTP_RESPONSE","APPLICATION","DATABASE","SYSTEM_RESOURCE"))
            lifecycleOrder.verify(evidence).localLifecycle(source,true);
        lifecycleOrder.verify(lifecycleCallback).run();
        assertThatThrownBy(() -> lifecycle.registerLocalReadyCallback(lifecycleCallback))
                .hasMessage("R2_LIFECYCLE_READY_REGISTRATION");
    }
}
