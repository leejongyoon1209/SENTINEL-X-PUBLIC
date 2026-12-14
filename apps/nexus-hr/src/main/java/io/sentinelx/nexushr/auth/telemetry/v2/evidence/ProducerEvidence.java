package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import io.sentinelx.nexushr.auth.telemetry.v2.PseudonymIdentifier;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.format.DateTimeFormatterBuilder;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import tools.jackson.databind.ObjectMapper;

/** Disabled Spring default. Explicit local-test construction is NOT research authorization. */
@Component
public final class ProducerEvidence {
    public static final String VERSION = "f1-b1-producer-journal-v1";
    public static final String INTERVAL_VERSION = "f1-b1-source-observation-v1";
    private static final java.time.format.DateTimeFormatter UTC =
            new DateTimeFormatterBuilder().appendInstant(6).toFormatter();
    private final Scope scope;
    private final ProducerEvidenceJournal journal;
    private final Clock clock;
    private final Runnable runtimeAuthority;
    private final String observerEpoch = UUID.randomUUID().toString();
    private final Map<RequestTelemetryContext, Map<String, String>> enrolled = new IdentityHashMap<>();
    private final Map<String, Operation> events = new HashMap<>();
    private final Map<RequestTelemetryContext, Operation> requests = new IdentityHashMap<>();
    private final Map<UUID, RequestTelemetryContext> applicationOperations = new HashMap<>();
    private final Map<String, Instant> observedTimes = new HashMap<>();
    private SourceOpportunityTap opportunityTap;
    private boolean closed;
    private boolean uncertain;
    private int active;
    private int operations;

    public synchronized void attachOpportunityTap(SourceOpportunityTap tap) {
        if (scope == null || closed || opportunityTap != null || !tap.forRun(scope.runId()))
            throw new IllegalStateException("SOURCE_OPPORTUNITY_SCOPE");
        opportunityTap = tap;
    }

    public synchronized SourceOpportunityTap.Receipt sourceOpportunity(RequestTelemetryContext context,
            SourceOpportunityTap.Source source, Instant at) {
        if (context == null || (!context.d1Selected() && !requiresWitness(context)))
            return SourceOpportunityTap.Receipt.NONE;
        return sourceOpportunity(source, at);
    }

    public synchronized SourceOpportunityTap.Receipt sourceOpportunity(SourceOpportunityTap.Source source, Instant at) {
        if (opportunityTap == null || !runtimePermitted() || at.isBefore(scope.start()) || !at.isBefore(scope.end()))
            return SourceOpportunityTap.Receipt.NONE;
        return opportunityTap.open(source, at);
    }

    public synchronized void observeLocal(io.sentinelx.research.localasof.LocalEvidenceJournal observer) {
        if(scope==null || !observer.binding().runId().equals(scope.runId().toString())
                || !observer.binding().tenant().equals(scope.tenantId().toString())
                || !observer.binding().scope().equals(scope.scopeSha256()))
            throw new IllegalArgumentException("LOCAL_PRODUCER_SCOPE");
        for(var e:scope.epochs().entrySet())if(!observer.binding().epochs().get(e.getKey())
                .equals(e.getValue().keyVersion()+":"+e.getValue().keyEpoch()))
            throw new IllegalArgumentException("LOCAL_PRODUCER_EPOCH");
        journal.observeLocal(observer,clock);
    }
    /** Privacy-filtered factory bytes only; original UUID/payload are not rewritten. */
    public synchronized void localMaterial(UUID run,String source,String payload) {
        if(requiresWitness(run))localMaterial(source,payload);
    }
    public synchronized void localMaterial(String source,String payload) {
        if(journal!=null&&journal.local()!=null)journal.local().material(source,payload);
    }
    public synchronized void localLifecycle(String source,boolean running) {
        if(journal!=null&&journal.local()!=null) {
            if(running)requireLocalActive();
            journal.local().transition(source,running?"ACTIVATED":"INTERRUPTED",null,null);
        }
    }
    public synchronized void localCheckpoint() {
        if(journal!=null&&journal.local()!=null) {requireLocalActive();journal.local().checkpoint();}
    }
    public synchronized void localCheckpoint(Instant notBefore) {
        if(journal!=null&&journal.local()!=null) {
            requireLocalActive();
            journal.local().checkpoint(notBefore);
        }
    }
    public synchronized void sealLocalAfterDrain() throws java.io.IOException {
        if(!drained()||journal.local()==null)throw new IllegalStateException("R2_PRODUCER_DRAIN_UNCONFIRMED");
        journal.local().seal();
    }
    private void requireLocalActive() {
        if(!runtimePermitted()||closed||!journal.available()||clock.instant().isBefore(scope.start())||clock.instant().isAfter(scope.end())) {
            journal.local().fail();throw new IllegalStateException("LOCAL_PRODUCER_NOT_ACTIVE");
        }
    }
    public synchronized void localSamplerReturned(UUID event,Instant end,boolean partial,boolean aborted) {
        if(journal!=null&&journal.local()!=null) {
            journal.local().transition("SYSTEM_RESOURCE",aborted?"INTERRUPTED":partial?"PARTIAL":"SAMPLE_RETURNED",
                    event==null?null:event.toString(),end);
        }
    }
    public synchronized void localSchedulerFact(Map<String,Object> fact) {
        if(journal==null||journal.local()==null)throw new IllegalStateException("LOCAL_SCHEDULER_TAP_REQUIRED");
        if(!fact.get("phase").equals("STOPPED"))requireLocalActive();
        journal.local().scheduler(fact);
    }

    public ProducerEvidence() { scope = null; journal = null; clock = Clock.systemUTC(); runtimeAuthority=null; }

    public ProducerEvidence(Scope scope, ProducerEvidenceJournal journal, Clock clock) {
        this(scope,journal,clock,null);
    }

    public ProducerEvidence(Scope scope, ProducerEvidenceJournal journal, Clock clock,Runnable runtimeAuthority) {
        this.scope = java.util.Objects.requireNonNull(scope);
        this.journal = java.util.Objects.requireNonNull(journal);
        this.clock = java.util.Objects.requireNonNull(clock);
        this.runtimeAuthority=runtimeAuthority;
    }

    private boolean runtimePermitted() {
        if(runtimeAuthority==null)return true; // Unchanged disabled/default and existing offline harness.
        try { runtimeAuthority.run();return !closed; }
        catch(RuntimeException failure) { closed=true;uncertain=true;return false; }
    }

    public void requireSourceRun(UUID run) {
        if (scope != null && !scope.runId().equals(run))
            throw new IllegalArgumentException("B1_SOURCE_RUN_MISMATCH");
    }

    public synchronized UUID bindApplicationOperation(RequestTelemetryContext context, UUID operation, UUID normalRun) {
        if (!allowSource(context)) throw new IllegalStateException("B1_SOURCE_UNAVAILABLE");
        if(applicationOperations.containsKey(operation))throw new IllegalArgumentException("B1_APPLICATION_OPERATION_COLLISION");
        if (enrolled.containsKey(context)) {
            if (applicationOperations.size() >= 4096 || applicationOperations.putIfAbsent(operation, context) != null)
                throw new IllegalArgumentException("B1_APPLICATION_OPERATION_COLLISION");
        }
        return runFor(context, normalRun);
    }

    public synchronized UUID applicationRun(UUID operation, UUID normalRun) {
        var context = applicationOperations.get(operation);
        if (context == null) return normalRun;
        if (!allowSource(context)) throw new IllegalStateException("B1_SOURCE_UNAVAILABLE");
        return runFor(context, normalRun);
    }

    public synchronized void contextObservation(RequestTelemetryContext context, String source,
            String transition, UUID event, Instant eventTime) {
        if (enrolled.containsKey(context)) {
            validate(context);
            sourceObservation(source, "TENANT", transition, event, eventTime, null);
        }
    }

    public synchronized SourcePublication beginSourcePublication(UUID run, String source, UUID event) {
        if (!requiresWitness(run)) return new SourcePublication(null, null, null, false);
        Instant at=observedTimes.get(source+":"+event);
        if (!allowPublication(run) || at==null) throw new IllegalStateException("B1_PUBLICATION_UNWITNESSED_OR_FENCED");
        sourceObservation(source,source.equals("SYSTEM_RESOURCE")?"SERVICE":"TENANT","PUBLICATION_ATTEMPT",event,at,null);
        active++;
        return new SourcePublication(source,event,at,true);
    }

    public final class SourcePublication implements AutoCloseable {
        private final String source; private final UUID event; private final Instant at; private boolean tracked;
        private boolean returned;
        private SourcePublication(String source, UUID event, Instant at, boolean tracked) {
            this.source=source;this.event=event;this.at=at;this.tracked=tracked;
        }
        public void returned() {
            synchronized(ProducerEvidence.this) {
                if(tracked) sourceObservation(source,source.equals("SYSTEM_RESOURCE")?"SERVICE":"TENANT",
                        "PUBLICATION_RETURNED",event,at,null);
                returned=true;
            }
        }
        @Override public void close() {
            synchronized(ProducerEvidence.this) {
                if(!tracked)return;
                try {
                    if(!returned) { uncertain=true;
                        // A closed fence cannot authorize more work. Missing post-fence evidence remains unknown.
                        if(!closed)sourceObservation(source,source.equals("SYSTEM_RESOURCE")?"SERVICE":"TENANT",
                                "PUBLICATION_UNKNOWN",event,at,null);
                    }
                } finally {active--;tracked=false;}
            }
        }
    }

    /** Restricted source observations in the SAME durable journal. Disabled by default.
     * An observation is not a completeness certificate, broker receipt or authorization.
     * Ingest time is null until a collector actually observes it. */
    public synchronized void sourceObservation(String source, String view, String transition,
            UUID eventId, Instant eventTime, Instant ingestTime) {
        if (scope == null) return;
        if(!runtimePermitted())throw new IllegalStateException("D1_SOURCE_UNAVAILABLE");
        if (!Set.of("AUTH", "HTTP_REQUEST", "HTTP_RESPONSE", "APPLICATION", "DATABASE", "SYSTEM_RESOURCE").contains(source)
                || !Set.of("TENANT", "SERVICE").contains(view)
                || (source.equals("SYSTEM_RESOURCE") && !view.equals("SERVICE"))
                || !Set.of("ACTIVATED", "DEACTIVATED", "SAMPLE_ATTEMPT", "OBSERVATION",
                    "COLLECTION_FAILED", "PERSISTENCE_FAILED", "OVERLAP_PREVENTED",
                    "CLOCK_REJECTED", "PUBLICATION_ATTEMPT", "PUBLICATION_RETURNED", "PUBLICATION_UNKNOWN").contains(transition))
            throw new IllegalArgumentException("B1_SOURCE_OBSERVATION_INVALID");
        Instant at = clock.instant();
        if (closed || at.isBefore(scope.start()) || at.isAfter(scope.end())
                || (eventTime != null && eventTime.isAfter(at))
                || (ingestTime != null && (eventTime == null || ingestTime.isBefore(eventTime)
                    || ingestTime.isAfter(at))) || (eventId != null && eventTime == null)
                || (transition.equals("OBSERVATION") && (eventId == null || eventTime == null))) {
            uncertain = true;
            throw new IllegalStateException("B1_SOURCE_OBSERVATION_SCOPE");
        }
        Map<String, Object> row = new HashMap<>();
        row.put("schema_version", INTERVAL_VERSION);
        row.put("kind", "SOURCE_INTERVAL"); row.put("scope_sha256", scope.scopeSha256());
        row.put("run_id", scope.runId().toString()); row.put("observer_epoch", observerEpoch);
        row.put("collection_epoch", null); // Producer cannot observe a collector incarnation.
        row.put("telemetry_source", source); row.put("view", view);
        row.put("tenant_id", view.equals("TENANT") ? scope.tenantId().toString() : null);
        row.put("source_epoch", Map.of("key_version", scope.epochs().get("SOURCE").keyVersion(),
                "key_epoch", scope.epochs().get("SOURCE").keyEpoch()));
        row.put("at", UTC.format(at)); row.put("transition", transition);
        row.put("event_id", eventId == null ? null : eventId.toString());
        row.put("event_time", eventTime == null ? null : UTC.format(eventTime));
        row.put("ingest_time", ingestTime == null ? null : UTC.format(ingestTime));
        if (Set.of("COLLECTION_FAILED", "PERSISTENCE_FAILED", "OVERLAP_PREVENTED", "CLOCK_REJECTED").contains(transition))
            uncertain = true;
        if (!journal.append(row)) {
            uncertain = true;
            throw new IllegalStateException("B1_SOURCE_OBSERVATION_UNAVAILABLE");
        }
        if(transition.equals("OBSERVATION")) {
            Instant prior=observedTimes.putIfAbsent(source+":"+eventId,eventTime);
            if(prior!=null&&!prior.equals(eventTime)){uncertain=true;throw new IllegalStateException("B1_SOURCE_IDENTITY_CONFLICT");}
        }
    }

    public record Epoch(String keyVersion, String keyEpoch) {
        public Epoch {
            if (keyVersion == null || !keyVersion.matches("[A-Za-z0-9._-]{1,32}")
                    || keyEpoch == null || !keyEpoch.matches("[A-Za-z0-9._-]{1,64}"))
                throw new IllegalArgumentException("B1_EPOCH_INVALID");
        }
    }

    public record Scope(UUID runId, UUID tenantId, String fixtureSha256, String schemaSha256,
            String scopeSha256, Map<String, Epoch> epochs, Set<String> accounts,
            Instant start, Instant end) {
        public Scope {
            java.util.Objects.requireNonNull(runId);
            java.util.Objects.requireNonNull(tenantId);
            for (String hash : new String[]{fixtureSha256, schemaSha256, scopeSha256}) {
                if (hash == null || !hash.matches("[0-9a-f]{64}"))
                    throw new IllegalArgumentException("B1_BINDING_INVALID");
            }
            epochs = Map.copyOf(epochs);
            accounts = Set.copyOf(accounts);
            if (!epochs.keySet().equals(Set.of("SOURCE", "ACTOR", "ACCOUNT", "INSTANCE"))
                    || accounts.size() > 4096 || accounts.stream().anyMatch(a -> !a.matches("[0-9a-f]{64}"))
                    || start == null || end == null || !start.isBefore(end))
                throw new IllegalArgumentException("B1_SCOPE_INVALID");
        }
        @Override public String toString() { return "Scope[RESTRICTED]"; }
    }

    public void requireSeparateNormalRun(UUID normalRun) {
        if (scope != null && scope.runId().equals(normalRun))
            throw new IllegalArgumentException("B1_NORMAL_RUN_COLLISION");
    }

    /** Called only by a controlled in-process harness. No HTTP binding or configuration activation. */
    public synchronized void enroll(RequestTelemetryContext context, Scope expected,
            Map<String, String> opportunities) {
        if(!runtimePermitted())throw new IllegalStateException("D1_SOURCE_UNAVAILABLE");
        if(context.d1Selected()) {
            D1Admission.requireScope(scope,expected);
            if(context.researchQuarantined())throw new IllegalStateException("D1_QUARANTINED");
            if(closed)throw new IllegalStateException("D1_FENCE_CLOSED");
            if(enrolled.containsKey(context))throw new IllegalArgumentException("D1_REPLAY_OR_COLLISION");
        }
        if (scope == null || !scope.equals(expected) || closed || enrolled.size() >= 4096
                || enrolled.containsKey(context) || opportunities.isEmpty() || opportunities.size() > 32)
            throw new IllegalArgumentException("B1_ENROLLMENT_INVALID");
        validate(context);
        for (var entry : opportunities.entrySet()) {
            if (!entry.getKey().matches("(AUTH:(AUTHENTICATION_ATTEMPT|AUTHENTICATION_SUCCESS|AUTHENTICATION_FAILURE|SESSION_CREATED|TOKEN_ISSUED|TOKEN_REFRESHED|TOKEN_REVOKED)|HTTP_REQUEST:HTTP_REQUEST|HTTP_RESPONSE:HTTP_RESPONSE)")
                    || !entry.getValue().matches("[a-z][a-z0-9-]{0,63}"))
                throw new IllegalArgumentException("B1_OPPORTUNITY_INVALID");
        }
        enrolled.put(context, Map.copyOf(opportunities));
    }

    /** Serializes receipt registration with the B1 fence; partial admission cannot retain run attribution. */
    public synchronized void guardedAdmission(RequestTelemetryContext context, Scope expected,
            Map<String, String> opportunities, Runnable registration) {
        synchronized(context) {
        enroll(context, expected, opportunities);
        try {
            if (!journal.available() || closed) throw new IllegalStateException("D1_SOURCE_UNAVAILABLE");
            registration.run();
            validate(context);
            if (closed || !journal.available()) throw new IllegalStateException("D1_FENCE_CLOSED");
        } catch (RuntimeException failure) {
            enrolled.remove(context);
            context.quarantineResearch();
            uncertain = true;
            throw failure;
        }
        }
    }

    public synchronized void rejectAdmission(RequestTelemetryContext context) {
        enrolled.remove(context);
        context.quarantineResearch();
        uncertain=true;
    }

    private void validate(RequestTelemetryContext context) {
        if(context.d1Selected()&&!context.researchBindingMatches())
            throw new IllegalArgumentException(context.researchBindingMismatch());
        var snapshot = context.d1Selected()?context.researchSnapshot():context.snapshot();
        if (!scope.tenantId().equals(snapshot.tenantId()) || context.requestId() == null
                || !context.requestId().matches("[0-9a-f]{32}")
                || context.requestStartTime().isBefore(scope.start())
                || !context.requestStartTime().isBefore(scope.end()))
            throw new IllegalArgumentException("B1_CONTEXT_SCOPE");
        for (PseudonymIdentifier id : new PseudonymIdentifier[]{snapshot.sourceId(), snapshot.actorId(), snapshot.accountKey()}) {
            if (id != null && !new Epoch(id.keyVersion(), id.keyEpoch()).equals(scope.epochs().get(id.domain().name())))
                throw new IllegalArgumentException("B1_CONTEXT_EPOCH");
        }
        if (snapshot.accountKey() != null && !scope.accounts().contains(snapshot.accountKey().value()))
            throw new IllegalArgumentException("B1_ACCOUNT_SCOPE");
    }

    public synchronized UUID runFor(RequestTelemetryContext context, UUID normalRun) {
        if (context == null) return normalRun;
        if(enrolled.containsKey(context)&&!runtimePermitted())throw new IllegalStateException("D1_SOURCE_UNAVAILABLE");
        if(context.researchQuarantined()||(context.d1Selected()&&context.snapshot().unavailable().containsKey("d1_admission")))
            throw new IllegalStateException("D1_QUARANTINED");
        return enrolled.containsKey(context) ? scope.runId() : normalRun;
    }

    public synchronized boolean allowSource(RequestTelemetryContext context) {
        if (context == null) return true;
        if (!d1JournalAvailable(context)) return false;
        if(context.researchQuarantined()||(context.d1Selected()&&context.snapshot().unavailable().containsKey("d1_admission")))return false;
        if (!enrolled.containsKey(context)) return true;
        if(!runtimePermitted())return false;
        try { validate(context); }
        catch (IllegalArgumentException failure) {
            uncertain = true;
            if(context.d1Selected()) {
                context.quarantineResearch();
                context.markUnavailable("d1_admission",D1Admission.reason(failure));
            }
            return false;
        }
        if (closed) {
            uncertain = true;
            if(context.d1Selected())context.markUnavailable("d1_admission","D1_FENCE_CLOSED");
            return false;
        }
        return true;
    }

    private boolean d1JournalAvailable(RequestTelemetryContext context) {
        if (context.d1Selected() && (journal == null || !journal.available())) {
            uncertain = true;
            D1Admission.unavailable(context, "D1_B1_EVIDENCE_UNAVAILABLE");
            return false;
        }
        return true;
    }

    public synchronized boolean allowPublication(UUID run) {
        return scope == null || !scope.runId().equals(run) || (runtimePermitted() && !closed && journal.available()
                &&(runtimeAuthority==null||!uncertain));
    }

    public synchronized boolean requiresWitness(RequestTelemetryContext context) { return enrolled.containsKey(context); }
    public boolean requiresWitness(UUID run) { return scope != null && scope.runId().equals(run); }

    public synchronized boolean httpIngress(RequestTelemetryContext context) {
        if (!enrolled.containsKey(context)) return true;
        if (!allowSource(context) || requests.containsKey(context) || operations >= 4096) { uncertain = true; return false; }
        String opportunity = enrolled.get(context).get("HTTP_REQUEST:HTTP_REQUEST");
        if (opportunity == null) { uncertain = true; return false; }
        active++;
        var operation = new Operation("operation-" + ++operations, "HTTP_REQUEST", opportunity, "HTTP_REQUEST");
        requests.put(context, operation);
        operation.write("HTTP_INGRESS", Map.of("request_id", context.requestId(), "ingress_time", UTC.format(context.requestStartTime())));
        if (!d1JournalAvailable(context)) return false;
        httpTransaction(operation, "INGRESS", false);
        return true;
    }

    public synchronized boolean allowTerminal(RequestTelemetryContext context) {
        if (context == null) return true;
        if (!d1JournalAvailable(context)) return false;
        if(context.researchQuarantined()||(context.d1Selected()&&context.snapshot().unavailable().containsKey("d1_admission")))return false;
        if (!enrolled.containsKey(context)) return true;
        if(!runtimePermitted())return false;
        try { validate(context); }
        catch (IllegalArgumentException failure) { uncertain = true; return false; }
        return requests.containsKey(context);
    }

    public synchronized void httpTerminal(RequestTelemetryContext context, Instant terminal, UUID request, UUID response) {
        Operation operation = requests.get(context);
        if (operation == null) { if (enrolled.containsKey(context)) uncertain = true; return; }
        Map<String, Object> data = new HashMap<>();
        data.put("request_id", context.requestId()); data.put("terminal_at", UTC.format(terminal));
        data.put("request_event_id", request == null ? null : request.toString());
        data.put("response_event_id", response == null ? null : response.toString());
        operation.write("HTTP_TERMINAL", data);
        httpTransaction(operation, "TERMINAL", true);
    }

    private void httpTransaction(Operation operation, String phase, boolean release) {
        if (!TransactionSynchronizationManager.isSynchronizationActive()
                || !TransactionSynchronizationManager.isActualTransactionActive()) {
            uncertain = true;
            operation.write("HTTP_TX", Map.of("phase", phase, "update", "UNKNOWN"));
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override public void afterCompletion(int status) {
                String update = status == STATUS_COMMITTED ? "COMMITTED" : status == STATUS_ROLLED_BACK ? "ROLLED_BACK" : "UNKNOWN";
                synchronized (ProducerEvidence.this) {
                    operation.write("HTTP_TX", Map.of("phase", phase, "update", update));
                    if (!update.equals("COMMITTED")) uncertain = true;
                    if (release && !operation.finished && update.equals("COMMITTED")) {
                        active--; operation.finished = true;
                        requests.values().remove(operation);
                    }
                }
            }
        });
    }

    public synchronized Operation source(RequestTelemetryContext context, String source, String observation) {
        if (context == null) return null;
        if (context.d1Selected() && !allowSource(context)) return null;
        Map<String, String> opportunities = enrolled.get(context);
        if (opportunities == null) return null;
        try { validate(context); }
        catch (IllegalArgumentException failure) { uncertain = true; return null; }
        if (closed || operations >= 4096 || !opportunities.containsKey(source + ":" + observation)) {
            uncertain = true;
            return null;
        }
        active++;
        Operation operation = new Operation("operation-" + ++operations, source,
                opportunities.get(source + ":" + observation), observation);
        operation.write("SOURCE_INTENT", Map.of("observation", observation));
        if (!d1JournalAvailable(context)) return null;
        return operation;
    }

    public synchronized Operation publication(UUID run, String source, UUID eventId) {
        if (scope == null || !scope.runId().equals(run)) return null;
        if(!runtimePermitted()||(runtimeAuthority!=null&&uncertain))return null;
        Operation original = events.get(source + ":" + eventId);
        if (closed || original == null || operations >= 4096) { uncertain = true; return null; }
        active++;
        Operation operation = new Operation("operation-" + ++operations, source, original.opportunity, original.observation);
        operation.eventId = eventId;
        operation.write("SEND_INTENT", Map.of());
        return operation;
    }

    /** Stops only this harness's new source/send work; never asserts external quiescence. */
    public synchronized boolean fence() {
        closed = true;
        if (scope == null) return false;
        boolean drained = active == 0 && !uncertain && journal.available();
        write("FENCE", "fence", "AUTH", "fence", null,
                Map.of("drained", drained, "active", active, "external_fence", false));
        return drained && journal.available();
    }

    public synchronized boolean uncertain() { return uncertain || (journal != null && !journal.available())
            || (opportunityTap != null && !opportunityTap.healthy()); }
    /** Pure local postcondition, not an external fence/commit/completeness certificate. */
    public synchronized boolean drained() {return closed&&active==0&&journal!=null&&!uncertain();}
    public synchronized int activeOperations() {return active;}

    private synchronized void write(String kind, String operation, String source, String opportunity,
            UUID eventId, Map<String, Object> data) {
        Map<String, Object> row = new HashMap<>();
        row.put("schema_version", VERSION);
        row.put("kind", kind);
        row.put("run_id", scope.runId().toString());
        row.put("scope_sha256", scope.scopeSha256());
        row.put("operation_ref", operation);
        row.put("telemetry_source", source);
        row.put("opportunity_ref", opportunity);
        row.put("event_id", eventId == null ? null : eventId.toString());
        row.put("at", UTC.format(clock.instant()));
        row.put("data", data);
        if (!journal.append(row)) uncertain = true;
    }

    public final class Operation {
        private final String ref;
        private final String source;
        private final String opportunity;
        private final String observation;
        private UUID eventId;
        private boolean finished;
        private boolean registered;
        private String outcome = "UNKNOWN";
        private boolean exhausted;

        private Operation(String ref, String source, String opportunity, String observation) {
            this.ref = ref; this.source = source; this.opportunity = opportunity; this.observation = observation;
        }

        public void created(UUID id, String payload) {
            eventId = id;
            try {
                var root = new ObjectMapper().readTree(payload);
                if (!id.toString().equals(root.path("event_id").asText())
                        || !source.equals(root.path("telemetry_source").asText())
                        || !"2.0.0".equals(root.path("source_schema_version").asText()))
                    throw new IllegalArgumentException("B1_SOURCE_BINDING");
                Map<String, Object> safe = new HashMap<>();
                String eventTime = root.path("event_time").asText();
                Instant observed = Instant.parse(eventTime);
                if (observed.isBefore(scope.start()) || !observed.isBefore(scope.end()))
                    throw new IllegalArgumentException("B1_EVENT_TIME");
                var correlation = root.path("correlation");
                String request = correlation.path("request_id").asText();
                if (!request.matches("[0-9a-f]{32}")
                        || !scope.tenantId().toString().equals(correlation.path("tenant_id").asText()))
                    throw new IllegalArgumentException("B1_EVENT_SCOPE");
                String account = correlation.path("account_key").isNull() ? null : correlation.path("account_key").asText();
                if (account != null && !scope.accounts().contains(account))
                    throw new IllegalArgumentException("B1_EVENT_ACCOUNT");
                Map<String, Object> contexts = new HashMap<>();
                for (String purpose : scope.epochs().keySet()) {
                    var value = root.path("pseudonym_contexts").path(purpose.toLowerCase(java.util.Locale.ROOT));
                    if (value.isNull()) contexts.put(purpose, null);
                    else {
                        var epoch = new Epoch(value.path("key_version").asText(), value.path("key_epoch").asText());
                        if (!scope.epochs().get(purpose).equals(epoch)) throw new IllegalArgumentException("B1_EVENT_EPOCH");
                        contexts.put(purpose, Map.of("key_version", epoch.keyVersion(), "key_epoch", epoch.keyEpoch()));
                    }
                }
                if (source.equals("AUTH") && !observation.equals(root.path("payload").path("auth_event_type").asText()))
                    throw new IllegalArgumentException("B1_EVENT_OBSERVATION");
                safe.put("event_time", UTC.format(observed));
                safe.put("request_id", request);
                safe.put("tenant_id", scope.tenantId().toString());
                safe.put("account_key", account);
                safe.put("source_epochs", contexts);
                safe.put("observation", observation);
                safe.put("outbox_payload_sha256", HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                        .digest(payload.getBytes(StandardCharsets.UTF_8))));
                write("CREATED", safe);
                localMaterial(source,payload);
                synchronized (ProducerEvidence.this) {
                    String key = source + ":" + id;
                    if (events.putIfAbsent(key, this) != null) uncertain = true;
                }
            } catch (java.security.NoSuchAlgorithmException | RuntimeException failure) {
                synchronized (ProducerEvidence.this) { uncertain = true; }
            }
        }

        public void outcome(String value) {
            if (!Set.of("ACK", "UNKNOWN").contains(value)) throw new IllegalArgumentException("B1_OUTCOME");
            outcome = value;
            if (value.equals("UNKNOWN")) synchronized (ProducerEvidence.this) { uncertain = true; }
            write("SEND_OUTCOME", Map.of("outcome", value));
        }

        public void exhausted() { exhausted = true; }

        public void loss(String category) {
            if (!Set.of("PERSISTENCE_FAILED", "TERMINAL_DELIVERY_FAILED", "REJECTED_SOURCE").contains(category))
                throw new IllegalArgumentException("B1_LOSS_CATEGORY");
            synchronized (ProducerEvidence.this) { uncertain = true; }
            write("LOSS", Map.of("category", category));
        }

        public void transaction(String kind) {
            if (!Set.of("OUTBOX_TX", "SEND_TX").contains(kind) || registered)
                throw new IllegalArgumentException("B1_TRANSACTION_KIND");
            registered = true;
            if (!TransactionSynchronizationManager.isSynchronizationActive()
                    || !TransactionSynchronizationManager.isActualTransactionActive()) {
                complete(kind, "UNKNOWN");
                return;
            }
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override public void afterCompletion(int status) {
                    complete(kind, status == STATUS_COMMITTED ? "COMMITTED"
                            : status == STATUS_ROLLED_BACK ? "ROLLED_BACK" : "UNKNOWN");
                }
            });
        }

        private void complete(String kind, String update) {
            synchronized (ProducerEvidence.this) {
                write(kind, Map.of("update", update, "outcome", outcome));
                if (exhausted && "COMMITTED".equals(update)) loss("TERMINAL_DELIVERY_FAILED");
                if (!finished) { active--; finished = true; }
                if (!"COMMITTED".equals(update)) uncertain = true;
            }
        }

        private void write(String kind, Map<String, Object> data) {
            ProducerEvidence.this.write(kind, ref, source, opportunity, eventId, data);
        }
    }
}
