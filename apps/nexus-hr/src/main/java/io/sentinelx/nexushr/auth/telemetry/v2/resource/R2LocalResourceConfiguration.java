package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryPseudonymizer;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.OwnerD1RuntimeProvider;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.LocalSourceLifecycle;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.ScopedPublicationStatus;
import io.sentinelx.nexushr.auth.telemetry.v2.database.DatabaseTelemetrySuppression;
import io.sentinelx.nexushr.auth.telemetry.v2.r2.R2LocalAsofProperties;
import io.sentinelx.research.localasof.LocalEvidenceJournal;
import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;

/** Private scheduler: never participates in Spring's default TaskScheduler selection. */
@Configuration(proxyBeanMethods = false)
@Profile("r2-local-asof")
@ConditionalOnProperty(prefix = "sentinel.research.r2.local-asof", name = "enabled", havingValue = "true")
public class R2LocalResourceConfiguration {
    private static final org.slf4j.Logger LOGGER = org.slf4j.LoggerFactory.getLogger(R2LocalResourceConfiguration.class);
    @Bean(destroyMethod = "close")
    Runtime r2LocalResourceRuntime(SystemResourceSampler sampler, ObjectProvider<Clock> clocks,
            SystemResourceTelemetryProperties resource, TelemetryPseudonymizer pseudonymizer,
            R2LocalAsofProperties settings, OwnerD1RuntimeProvider owner, LocalSourceLifecycle lifecycle,
            @Qualifier("r2ProducerFacts") LocalEvidenceJournal facts,
            List<ScopedPublicationStatus> publications) {
        if (sampler.sourceEvidence() != owner.producer())
            throw new IllegalStateException("R2_RESOURCE_PRODUCER_MISMATCH");
        var instance = pseudonymizer.instance(resource.instanceScope())
                .orElseThrow(() -> new IllegalStateException("R2_RESOURCE_INSTANCE_REQUIRED"));
        if(publications.size()!=5||!publications.stream().map(ScopedPublicationStatus::detailKey)
                .collect(java.util.stream.Collectors.toSet())
                .equals(java.util.Set.of("datasetV2AuthPublication","datasetV2HttpPublication",
                        "datasetV2ApplicationPublication","datasetV2DatabasePublication","datasetV2SystemResourcePublication")))
            throw new IllegalStateException("R2_PILOT_DRAIN_SOURCES");
        Clock clock = clocks.getIfAvailable(Clock::systemUTC);
        var schedule = LocalResourceSchedule.GRID_SCHEDULE_ID.equals(settings.scheduleId())
                ? new LocalResourceSchedule(sampler, clock, settings.scheduleId(), instance.value(), settings.pilotStart())
                : new LocalResourceSchedule(sampler, clock, settings.scheduleId(), instance.value());
        var runtime = new Runtime(schedule,
                owner, new Pilot(settings.pilotStart(),clock,lifecycle,facts,List.copyOf(publications)));
        sampler.registerLocalReadyCallback(runtime::samplerReady);
        lifecycle.registerLocalReadyCallback(runtime::lifecycleReady);
        return runtime;
    }

    private record Pilot(Instant start,Clock clock,LocalSourceLifecycle sources,
                         LocalEvidenceJournal facts,List<ScopedPublicationStatus> publications) {}

    static final class Runtime implements AutoCloseable {
        private final LocalResourceSchedule schedule;
        private final ThreadPoolTaskScheduler scheduler = new ThreadPoolTaskScheduler();
        private final OwnerD1RuntimeProvider owner;
        private final Pilot pilot;
        private boolean samplerReady, lifecycleReady, started, closed, sealed;
        private long drainDeadline;

        Runtime(LocalResourceSchedule schedule, OwnerD1RuntimeProvider owner) {
            this(schedule,owner,null);
        }

        private Runtime(LocalResourceSchedule schedule, OwnerD1RuntimeProvider owner,Pilot pilot) {
            this.schedule = schedule; this.owner = owner; this.pilot=pilot;
            scheduler.setPoolSize(1);
            scheduler.setThreadNamePrefix("r2-resource-");
            scheduler.setWaitForTasksToCompleteOnShutdown(true);
            scheduler.setExecuteExistingDelayedTasksAfterShutdownPolicy(false);
            scheduler.setContinueExistingPeriodicTasksAfterShutdownPolicy(false);
            schedule.configure(scheduler);
        }

        void samplerReady() { ready(true); }
        void lifecycleReady() { ready(false); }
        private synchronized void ready(boolean sampler) {
            if (started || closed || (sampler ? samplerReady : lifecycleReady))
                throw new IllegalStateException("R2_LOCAL_SCHEDULER_SINGLE_USE");
            if (sampler) samplerReady = true; else lifecycleReady = true;
            if (!samplerReady || !lifecycleReady) return;
            try { owner.revalidate(); }
            catch (IOException failure) { throw new IllegalStateException("R2_OWNER_REVALIDATION_FAILED", failure); }
            started = true;
            try {
                scheduler.initialize(); schedule.start(scheduler);
                if(pilot!=null)schedulePilot();
            }
            catch (RuntimeException | Error failure) {
                try { close(); } catch (RuntimeException secondary) { failure.addSuppressed(secondary); }
                throw failure;
            }
        }

        private void schedulePilot() {
            for(long offset:new long[]{-1,60,120}) {
                Instant boundary=pilot.start().plusSeconds(offset);
                schedulePilotBoundary(boundary,()->owner.producer().localCheckpoint(boundary));
            }
            schedulePilotBoundary(pilot.start().plusSeconds(240),this::beginDrain);
        }

        private void schedulePilotBoundary(Instant boundary, Step step) {
            scheduler.schedule(()->pilotStep(()->{
                LocalResourceSchedule.awaitLogicalDue(pilot.clock(),boundary,"R2_PILOT_BOUNDARY_EARLY");
                step.run();
            }),LocalResourceSchedule.guardedDispatchAt(boundary));
        }

        @FunctionalInterface
        private interface Step {void run() throws IOException;}

        private synchronized void pilotStep(Step step) {
            if(closed||sealed)return;
            try {step.run();}
            catch(IOException|RuntimeException failure) {
                String code=failure.getMessage();
                LOGGER.error("R2_PILOT_PRODUCER_STOP_UNVERIFIED code={}",
                        code!=null&&code.matches("(R2|D1)_[A-Z_]+")?code:failure.getClass().getSimpleName());
                pilot.facts().fail();
                try {owner.close();}catch(RuntimeException secondary){failure.addSuppressed(secondary);}
                try {close();}catch(RuntimeException secondary){failure.addSuppressed(secondary);}
                throw new IllegalStateException("R2_PILOT_PRODUCER_STOP_UNVERIFIED",failure);
            }
        }

        private void beginDrain() throws IOException {
            owner.beginLocalPilotDrain();
            drainDeadline=System.nanoTime()+java.time.Duration.ofSeconds(20).toNanos();
            // This task shares the single RESOURCE scheduler, after the last invocation/trigger.
            schedule.stopForLocalPilot();
            owner.producer().localCheckpoint(pilot.start().plusSeconds(240)); // Actual cutoff task time; late stays late.
            observeDrain();
        }

        private void checkDrainDeadline() {
            if(System.nanoTime()-drainDeadline>=0||!pilot.clock().instant().isBefore(pilot.start().plusSeconds(260)))
                throw new IllegalStateException("R2_PILOT_DRAIN_TIMEOUT");
        }

        private void observeDrain() throws IOException {
            checkDrainDeadline();owner.revalidate();
            boolean pending=!owner.localPilotIngressComplete()||owner.producer().activeOperations()!=0;
            try(var ignored=DatabaseTelemetrySuppression.open()) {
                for(var source:pilot.publications()) {
                    var counts=source.forRun(owner.scope().runId());
                    if(!owner.scope().runId().toString().equals(counts.get("collectionRunId"))
                            ||counter(counts,"failed")!=0||counter(counts,"rejected")!=0)
                        throw new IllegalStateException("R2_PILOT_OUTBOX_UNVERIFIED");
                    pending|=counter(counts,"pending")!=0;
                    checkDrainDeadline();
                }
            }
            if(owner.producer().uncertain())throw new IllegalStateException("R2_PILOT_PRODUCER_UNCERTAIN");
            if(pending||owner.producer().activeOperations()!=0) {
                scheduler.schedule(()->pilotStep(this::observeDrain),pilot.clock().instant().plusMillis(250));
                return;
            }
            pilot.sources().stopped();
            owner.revalidate();owner.close();
            checkDrainDeadline();
            owner.producer().sealLocalAfterDrain();
            sealed=true;
        }

        private static long counter(java.util.Map<String,Object> counts,String name) {
            if(!(counts.get(name) instanceof Long value)||value<0)throw new IllegalStateException("R2_PILOT_OUTBOX_COUNTER");
            return value;
        }

        @Override public synchronized void close() {
            if (closed) return;
            closed = true;
            try { schedule.close(); }
            finally {
                if(pilot!=null&&started&&!sealed)pilot.facts().fail();
                if(started)scheduler.shutdown();
            }
        }
    }
}
