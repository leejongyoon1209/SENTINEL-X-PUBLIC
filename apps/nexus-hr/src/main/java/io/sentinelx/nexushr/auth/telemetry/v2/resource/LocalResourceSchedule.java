package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import java.time.*;
import java.util.*;
import java.util.concurrent.ScheduledFuture;
import io.sentinelx.nexushr.auth.telemetry.v2.evidence.SourceOpportunityTap;
import org.springframework.scheduling.TaskScheduler;
import org.springframework.scheduling.Trigger;
import org.springframework.scheduling.TriggerContext;
import org.springframework.scheduling.support.PeriodicTrigger;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;

/** Default-off registration port. Actual Spring TriggerContext completion is used;
 * sample_end/body finally/next-due alone NEVER attest scheduler success.
 * Runtime profile must exclude the original annotated task before selecting this port.
 */
public final class LocalResourceSchedule implements Trigger, Runnable, AutoCloseable {
    public static final String GRID_SCHEDULE_ID = "r2-resource-grid-10s-v2";
    private static final Duration DISPATCH_GUARD = Duration.ofMillis(20);
    private static final Duration MAX_EARLY_WAIT = Duration.ofMillis(250);
    private static final org.slf4j.Logger LOGGER = org.slf4j.LoggerFactory.getLogger(LocalResourceSchedule.class);
    private final SystemResourceSampler sampler;
    private final Clock clock;
    private final PeriodicTrigger periodic = new PeriodicTrigger(Duration.ofSeconds(10));
    private final String schedule, instance, schedulerId=UUID.randomUUID().toString();
    private final Instant cadenceAnchor;
    private final Object owner;
    private ScheduledFuture<?> future;
    private Instant due, started, returned;
    private SystemResourceSampler.LocalResult result;
    private SourceOpportunityTap.Receipt opportunity=SourceOpportunityTap.Receipt.NONE;
    private int sequence;
    private boolean registered, running, failed, stopped;
    private final java.util.concurrent.RejectedExecutionHandler rejected=(task,executor)->{
        var primary=new java.util.concurrent.RejectedExecutionException("LOCAL_SCHEDULER_ENQUEUE_REJECTED");
        synchronized(this){fail(primary);}throw primary;
    };

    public LocalResourceSchedule(SystemResourceSampler sampler,Clock clock,String schedule,String instance) {
        this(sampler,clock,schedule,instance,null,false);
    }
    public LocalResourceSchedule(SystemResourceSampler sampler,Clock clock,String schedule,String instance,
                                 Instant cadenceAnchor) {
        this(sampler,clock,schedule,instance,cadenceAnchor,true);
    }
    private LocalResourceSchedule(SystemResourceSampler sampler,Clock clock,String schedule,String instance,
                                  Instant cadenceAnchor,boolean anchored) {
        if(!sampler.interval().equals(Duration.ofSeconds(10))||schedule==null||!schedule.matches("[a-zA-Z0-9._-]{1,64}")
                ||instance==null||!instance.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("LOCAL_SCHEDULER_BINDING");
        if(anchored&&(!GRID_SCHEDULE_ID.equals(schedule)||cadenceAnchor==null
                ||!cadenceAnchor.equals(cadenceAnchor.truncatedTo(java.time.temporal.ChronoUnit.MINUTES))))
            throw new IllegalArgumentException("LOCAL_SCHEDULER_GRID_BINDING");
        this.sampler=sampler;this.clock=Objects.requireNonNull(clock);this.schedule=schedule;this.instance=instance;
        this.cadenceAnchor=cadenceAnchor;
        this.owner=sampler.claimLocalScheduler(this::close);
    }
    private Map<String,Object> fact(String phase) {
        Map<String,Object> d=new TreeMap<>();d.put("version",cadenceAnchor==null?
                "local-resource-schedule-v1":"local-resource-schedule-v2");d.put("phase",phase);
        if(cadenceAnchor!=null) {
            d.put("cadence_anchor_at",cadenceAnchor.toString());d.put("cadence_seconds",10);
            d.put("cadence_mode","ANCHORED_FIXED_RATE");
        }
        d.put("schedule",schedule);d.put("scheduler_id",schedulerId);d.put("instance_id",instance);
        d.put("invocation",sequence);if(due!=null)d.put("due_at",due.toString());return d;
    }
    private void emit(Map<String,Object> data){sampler.sourceEvidence().localSchedulerFact(data);}
    private void reject(String code){failed=true;throw new IllegalStateException("LOCAL_SCHEDULER_"+code);}
    private void fail(Throwable primary) {
        failed=true;
        opportunity.incomplete(started==null?SourceOpportunityTap.Outcome.MISSED:SourceOpportunityTap.Outcome.FAILED,
                clock.instant());
        String code=primary.getMessage();
        LOGGER.error("R2_RESOURCE_SCHEDULER_FAILED invocation={} code={}",sequence,
                code!=null&&code.matches("LOCAL_SCHEDULER_[A-Z_]+")?code:primary.getClass().getSimpleName());
        try{var d=fact("FAILED");d.put("failure_code",primary instanceof java.util.concurrent.RejectedExecutionException?
                "ENQUEUE_REJECTED":primary instanceof IllegalStateException?"SCHEDULER_STATE_OR_EVIDENCE_UNCERTAIN":"BODY_FAILED");emit(d);}
        catch(RuntimeException secondary){primary.addSuppressed(secondary);}
    }
    /** Spring waits on a monotonic timer and records actual start using the wall clock.
     * Keep the logical due unpadded for the fixed-delay evidence and fail if it is still missed. */
    static Instant guardedDispatchAt(Instant logicalDue) {
        return logicalDue.plus(DISPATCH_GUARD);
    }

    /** Retained instance port used by the guarded owner pilot's precompiled Runtime. */
    Instant awaitPilotBoundary(Instant due, String failureCode) {
        return awaitLogicalDue(clock, due, failureCode);
    }

    /** The monotonic executor may wake before the same boundary on the wall clock. */
    static Instant awaitLogicalDue(Clock clock, Instant due, String failureCode) {
        Instant observed = clock.instant();
        if (!observed.isBefore(due)) return observed;
        LOGGER.info("R2_LOGICAL_BOUNDARY_EARLY due={} observed={}", due, observed);
        long start = System.nanoTime();
        while (observed.isBefore(due)) {
            Duration early = Duration.between(observed, due);
            long remaining = MAX_EARLY_WAIT.toNanos() - (System.nanoTime() - start);
            if (early.compareTo(MAX_EARLY_WAIT) > 0 || remaining <= 0)
                throw new IllegalStateException(failureCode);
            try {
                Thread.sleep(Duration.ofNanos(Math.min(early.toNanos(), remaining)));
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(failureCode, interrupted);
            }
            observed = clock.instant();
        }
        return observed;
    }
    /** Dedicated scheduler only; caller initializes it after this default-off configuration. */
    public synchronized void configure(ThreadPoolTaskScheduler scheduler) {
        if(registered||failed||stopped)throw new IllegalStateException("LOCAL_SCHEDULER_SINGLE_USE");
        scheduler.setClock(clock);scheduler.setRejectedExecutionHandler(rejected);
        scheduler.setErrorHandler(primary->{synchronized(this){fail(primary);}});
        scheduler.setRemoveOnCancelPolicy(false);
    }
    public synchronized void start(TaskScheduler scheduler) {
        if(registered||failed||stopped)throw new IllegalStateException("LOCAL_SCHEDULER_SINGLE_USE");
        registered=true;
        try{
            if(scheduler.getClock()!=clock || !(scheduler instanceof ThreadPoolTaskScheduler nativeScheduler)
                    || nativeScheduler.getScheduledThreadPoolExecutor().getRejectedExecutionHandler()!=rejected)
                throw new IllegalStateException("LOCAL_SCHEDULER_CLOCK_OR_REJECTION_BINDING");
            future=scheduler.schedule(this,this);if(future==null)reject("REGISTRATION_MISSING");emit(fact("REGISTERED"));}
        catch(RuntimeException|Error primary){fail(primary);throw primary;}
    }
    @Override public synchronized Instant nextExecution(TriggerContext context) {
        if(stopped||failed)return null;
        try {
            if(context.getClock()!=clock)reject("CLOCK_BINDING");
            if(sequence>0) {
                if(running||returned==null||result==null||!Objects.equals(context.lastScheduledExecution(),guardedDispatchAt(due))
                        ||context.lastActualExecution()==null||context.lastCompletion()==null
                        ||context.lastActualExecution().isAfter(started)
                        ||context.lastActualExecution().isBefore(due.minus(MAX_EARLY_WAIT))
                        ||context.lastCompletion().isBefore(returned)||context.lastCompletion().isAfter(clock.instant()))reject("COMPLETION_CONTEXT");
            }else if(context.lastCompletion()!=null||context.lastActualExecution()!=null||context.lastScheduledExecution()!=null)reject("RESUME_FORBIDDEN");
            Instant next;
            if(cadenceAnchor==null)next=periodic.nextExecution(context);
            else if(sequence>0)next=due.plusSeconds(10);
            else {
                long step=Math.addExact(Math.floorDiv(Duration.between(cadenceAnchor,clock.instant()).getSeconds(),10),1);
                next=cadenceAnchor.plusSeconds(Math.multiplyExact(step,10));
            }
            if(sequence>0) {
                var d=fact("COMPLETED");d.put("started_at",started.toString());d.put("body_returned_at",returned.toString());
                d.put("completed_at",context.lastCompletion().toString());d.put("next_due",next.toString());
                d.put("outcome",result.outcome());
                if(result.event()!=null)d.put("event_id",result.event().toString());
                if(result.sampleEnd()!=null)d.put("sample_end",result.sampleEnd().toString());
                emit(d);
                if(result.event()!=null&&"OBSERVED".equals(result.outcome()))
                    opportunity.bound(context.lastCompletion(),result.event());
                else if(result.event()!=null&&"PARTIAL".equals(result.outcome()))
                    opportunity.partial(context.lastCompletion(),result.event());
                else opportunity.incomplete("PARTIAL".equals(result.outcome())?SourceOpportunityTap.Outcome.PARTIAL
                        :SourceOpportunityTap.Outcome.FAILED,context.lastCompletion());
            }
            due=next;started=null;returned=null;result=null;sequence++;
            opportunity=sampler.sourceEvidence().sourceOpportunity(SourceOpportunityTap.Source.SYSTEM_RESOURCE,due);
            var d=fact("PLANNED");d.put("basis",cadenceAnchor==null?
                    "SPRING_PERIODIC_TRIGGER_FIXED_DELAY":"SPRING_TRIGGER_ANCHORED_FIXED_RATE");emit(d);
            if(cadenceAnchor!=null&&!next.isAfter(clock.instant()))reject("GRID_SLOT_MISSED");
            return guardedDispatchAt(next);
        }catch(RuntimeException|Error primary){fail(primary);throw primary;}
    }
    @Override public void run() {
        synchronized(this) {
            if(!registered||stopped||failed||running||due==null||returned!=null)reject("INVOCATION_STATE");
            // Spring's lastActualExecution is the dispatch, while STARTED is
            // the actual body boundary after a bounded wall-clock recheck.
            Instant actualStart=awaitLogicalDue(clock,due,"LOCAL_SCHEDULER_EARLY_DISPATCH");
            if(cadenceAnchor!=null&&!actualStart.isBefore(due.plusSeconds(10)))reject("GRID_SLOT_MISSED");
            running=true;started=actualStart;var d=fact("STARTED");d.put("started_at",started.toString());emit(d);
        }
        try {
            var value=sampler.sampleLocally(owner);
            synchronized(this){result=value;returned=clock.instant();var d=fact("BODY_RETURNED");d.put("outcome",value.outcome());emit(d);}
        }catch(RuntimeException|Error primary){synchronized(this){fail(primary);}throw primary;}
        finally{synchronized(this){running=false;}}
    }
    /** Called by the same single scheduler after the preceding trigger completion. */
    synchronized void stopForLocalPilot() {
        if(!registered||failed||running||stopped||started!=null)
            throw new IllegalStateException("R2_RESOURCE_QUIESCENCE_UNCONFIRMED");
        close();
    }

    /** Explicit cancellation, never an interrupt/kill or automatic retry. */
    @Override public synchronized void close() {
        if(stopped)return;stopped=true;
        Instant at=clock.instant();
        opportunity.incomplete(!running&&started==null&&due!=null&&!at.isBefore(due)
                ?SourceOpportunityTap.Outcome.MISSED:SourceOpportunityTap.Outcome.INTERRUPTED,at);
        try{var d=fact("STOPPED");d.put("inflight",running);emit(d);}finally{if(future!=null)future.cancel(false);}
    }
}
