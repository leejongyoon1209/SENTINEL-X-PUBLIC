package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import jakarta.annotation.PreDestroy;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.ProducerEvidence;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(prefix = "nexus.telemetry-v2.system-resource-publication", name = "enabled", havingValue = "true")
final class SystemResourceSampler {
    private final ResourceMeasurementProvider provider;
    private final SystemResourceTelemetryDurabilityService durability;
    private final SystemResourceTelemetryProperties properties;
    private final SystemResourceSamplerEvidence evidence;
    private final Clock clock;
    private final ProducerEvidence sourceEvidence;
    private final AtomicBoolean ready = new AtomicBoolean();
    private final AtomicBoolean sampling = new AtomicBoolean();
    private final AtomicReference<Instant> previousEnd = new AtomicReference<>();
    record LocalResult(UUID event, Instant sampleEnd, String outcome) {}
    private volatile Object localOwner;
    private volatile Runnable localStop;
    private volatile Runnable localReady;
    synchronized void registerLocalReadyCallback(Runnable callback) {
        if(localOwner==null||localReady!=null||ready.get())throw new IllegalStateException("R2_SAMPLER_READY_REGISTRATION");
        localReady=java.util.Objects.requireNonNull(callback);
    }
    synchronized Object claimLocalScheduler(Runnable stop) {
        if(localOwner!=null||ready.get())throw new IllegalStateException("LOCAL_SCHEDULER_ALREADY_REGISTERED");
        localOwner=new Object();localStop=stop;return localOwner;
    }
    LocalResult sampleLocally(Object owner) {
        if(owner!=localOwner||owner==null)throw new IllegalStateException("LOCAL_SCHEDULER_OWNER");
        return sampleBody();
    }
    java.time.Duration interval(){return properties.sampleInterval();}
    ProducerEvidence sourceEvidence(){return sourceEvidence;}

    SystemResourceSampler(ResourceMeasurementProvider provider,
            SystemResourceTelemetryDurabilityService durability,
            SystemResourceTelemetryProperties properties,
            SystemResourceSamplerEvidence evidence, Clock clock) {
        this(provider, durability, properties, evidence, clock, new ProducerEvidence());
    }

    @org.springframework.beans.factory.annotation.Autowired
    SystemResourceSampler(ResourceMeasurementProvider provider,
            SystemResourceTelemetryDurabilityService durability,
            SystemResourceTelemetryProperties properties,
            SystemResourceSamplerEvidence evidence, Clock clock, ProducerEvidence sourceEvidence) {
        this.provider = provider; this.durability = durability;
        this.properties = properties; this.evidence = evidence; this.clock = clock;
        this.sourceEvidence = sourceEvidence;
        sourceEvidence.requireSourceRun(properties.collectionRunId());
    }

    @EventListener(ApplicationReadyEvent.class)
    void ready() { observation("ACTIVATED", null); ready.set(true); if(localReady!=null)localReady.run(); }

    @PreDestroy
    void stop() { ready.set(false); if(localStop!=null)localStop.run(); observation("DEACTIVATED", null); }

    private void observation(String transition, SystemResourceObservation event) {
        sourceEvidence.sourceObservation("SYSTEM_RESOURCE", "SERVICE", transition,
                event == null ? null : event.eventId(), event == null ? null : event.sampleEnd(), null);
    }

    void sample() {
        if(localOwner!=null) {
            localStop.run();throw new IllegalStateException("LOCAL_SCHEDULER_DUPLICATE_DEFAULT_TASK");
        }
        sampleBody();
    }
    private LocalResult sampleBody() {
        if (!ready.get()) return new LocalResult(null,null,"PENDING");
        if (!sampling.compareAndSet(false, true)) {
            evidence.overlapPrevented(); observation("OVERLAP_PREVENTED", null); return new LocalResult(null,null,"PENDING");
        }
        evidence.attempt();
        SystemResourceObservation completedObservation=null;
        boolean partial=false;
        Throwable primary=null;
        try {
            observation("SAMPLE_ATTEMPT", null);
            ResourceMeasurement measurement;
            try { measurement = provider.measure(); }
            catch (RuntimeException exception) { measurement = ResourceMeasurement.failed(); }
            Instant end = clock.instant();
            Instant prior = previousEnd.get();
            Instant start = prior == null ? end.minus(properties.sampleInterval()) : prior;
            if (!end.isAfter(start)) { evidence.failed(); observation("CLOCK_REJECTED", null); return new LocalResult(null,null,"FAILED"); }
            String availability = measurement.anyObserved() ? "OBSERVED" : "FAILED_COLLECTION";
            var observation = new SystemResourceObservation(UUID.randomUUID(), start, end,
                    availability, measurement);
            completedObservation=observation;partial=measurement.anyObserved()&&!measurement.allObservedOrNotApplicable();
            observation("OBSERVATION", observation);
            boolean persisted;
            try { persisted = durability.persist(observation); }
            catch (RuntimeException failure) {
                evidence.persistenceFailed();
                try { observation("PERSISTENCE_FAILED", observation); }
                catch (RuntimeException secondary) { failure.addSuppressed(secondary); }
                throw failure;
            }
            if (!persisted) {
                evidence.persistenceFailed(); observation("PERSISTENCE_FAILED", observation);
            }
            if (!measurement.anyObserved()) observation("COLLECTION_FAILED", observation);
            if (!measurement.anyObserved()) evidence.failed();
            else if (measurement.allObservedOrNotApplicable()) evidence.success();
            else evidence.partial();
            previousEnd.set(end);
            return new LocalResult(observation.eventId(),end,!persisted||!measurement.anyObserved()?"FAILED":partial?"PARTIAL":"OBSERVED");
        } catch(RuntimeException|Error failure) {
            primary=failure;throw failure;
        } finally {
            sampling.set(false);
            // Body-return observation only, NOT Spring scheduler completion/due attestation.
            try {
                sourceEvidence.localSamplerReturned(completedObservation==null?null:completedObservation.eventId(),
                        completedObservation==null?null:completedObservation.sampleEnd(),partial,primary!=null);
            } catch(RuntimeException|Error secondary) {
                if(primary!=null)primary.addSuppressed(secondary);else throw secondary;
            }
        }
    }
}
