package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.format.DateTimeFormatterBuilder;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import tools.jackson.databind.ObjectMapper;

/** Server-local admission only. No header resolver, issuer, enabling property or public endpoint. */
@Component
public final class IngressEvidence {
    public static final String VERSION = "f1-b3-server-journal-v1";
    private final ProducerEvidence.Scope scope;
    private final ProducerEvidenceJournal journal;
    private final Clock clock;
    private final Set<String> tokens = new HashSet<>();
    private final Set<UUID> attempts = new HashSet<>();
    private final Set<UUID> transports = new HashSet<>();
    private final Set<String> requests = new HashSet<>();
    private volatile boolean closed;
    public IngressEvidence() { scope=null; journal=null; clock=Clock.systemUTC(); }
    public IngressEvidence(ProducerEvidence.Scope scope, ProducerEvidenceJournal journal, Clock clock) {
        this.scope=java.util.Objects.requireNonNull(scope);this.journal=java.util.Objects.requireNonNull(journal);this.clock=java.util.Objects.requireNonNull(clock);
    }
    public void enroll(RequestTelemetryContext context, ProducerEvidence.Scope expected,
            UUID attempt, int index, UUID transport, String token, ProducerEvidence producer, Map<String,String> opportunities) {
        synchronized(producer) {
        synchronized(this) {
        if(context.d1Selected()) {
            D1Admission.requireScope(scope,expected);
            if(context.ingressReceipt()!=null||tokens.contains(token)||attempts.contains(attempt)
                    ||transports.contains(transport)||requests.contains(context.requestId()))
                throw new IllegalArgumentException("D1_REPLAY_OR_COLLISION");
            if(closed)throw new IllegalStateException("D1_FENCE_CLOSED");
        }
        if(scope==null||closed||!scope.equals(expected)||index<0||index>=4096||attempts.size()>=4096
                ||context.ingressReceipt()!=null||tokens.contains(token)||attempts.contains(attempt)||transports.contains(transport)||requests.contains(context.requestId())
                ||token==null||!token.matches("[0-9a-f]{32}")||attempt==null||transport==null)
            throw new IllegalArgumentException("B3_ENROLLMENT_INVALID");
        // Reuse B1's actual tenant/account/epoch/time admission, never a client claim.
        producer.guardedAdmission(context,expected,opportunities,()-> {
            var receipt=new Receipt(context,attempt,index,transport,token);
            // Reserve identities even when registration is interrupted: no retry can salvage it.
            tokens.add(token);attempts.add(attempt);transports.add(transport);requests.add(context.requestId());
            context.attachIngressReceipt(receipt);
            try { receipt.write("ENROLLED",Map.of()); }
            catch(RuntimeException failure) { receipt.unknown=true;throw failure; }
        });
        }
        }
    }
    public synchronized void closeFence() { closed=true; }

    synchronized boolean completedForLocalPilot(RequestTelemetryContext context) {
        var receipt=context.ingressReceipt();
        return receipt!=null&&receipt.context==context&&requests.contains(context.requestId())
                &&receipt.completed&&!receipt.unknown&&!context.researchQuarantined()
                &&!context.snapshot().unavailable().containsKey("d1_admission")&&journal.available();
    }
    public static void observe(RequestTelemetryContext context,String observedToken) {
        hook(context,()->context.ingressReceipt().ingress(observedToken));
    }
    public static void created(RequestTelemetryContext context,String source,UUID id,String payload) {
        hook(context,()->context.ingressReceipt().created(source,id,payload));
    }
    public static void stored(RequestTelemetryContext context,String source,UUID id,UUID run) {
        hook(context,()->context.ingressReceipt().stored(source,id,run));
    }
    public static void failed(RequestTelemetryContext context) {
        if(context==null)return;
        if(context.d1Selected()&&!context.snapshot().unavailable().containsKey("d1_admission"))
            context.markUnavailable("d1_admission","D1_SOURCE_UNAVAILABLE");
        try { if(context.ingressReceipt()!=null)context.ingressReceipt().fail(); }
        catch(RuntimeException failure) { if(!context.d1Selected())throw failure; }
    }
    public static void authReached(RequestTelemetryContext context) {
        hook(context,()->context.ingressReceipt().auth());
    }
    public static void complete(RequestTelemetryContext context,boolean synchronous) {
        if(synchronous)hook(context,()->context.ingressReceipt().complete());
    }
    private static void hook(RequestTelemetryContext context,Runnable observation) {
        if(context==null||context.ingressReceipt()==null)return;
        if(context.d1Selected()&&context.snapshot().unavailable().containsKey("d1_admission"))return;
        if(context.d1Selected()&&!context.researchBindingMatches()) {
            D1Admission.unavailable(context,context.researchBindingMismatch());
            return;
        }
        try { observation.run(); }
        catch(RuntimeException failure) {
            if(!context.d1Selected())throw failure;
            D1Admission.unavailable(context,D1Admission.reason(failure));
        }
    }
    public final class Receipt {
        private final RequestTelemetryContext context;
        private final UUID attempt,transport,ingress=UUID.randomUUID();
        private final int index;
        private final String token;
        private final Set<String> events=new HashSet<>();
        private boolean observed;
        private boolean authObserved;
        private boolean authAttempted;
        private boolean unknown;
        private boolean completed;
        private void fail() {
            synchronized(IngressEvidence.this) {
                if(unknown)return;
                unknown=true;
                write("SOURCE_UNKNOWN",Map.of());
            }
        }
        private void complete() {
            synchronized(IngressEvidence.this) {
                if(unknown||completed)return;
                completed=true;
                String reached=authObserved?"YES":authAttempted||closed?"UNKNOWN":"NO";
                write("PIPELINE_RETURNED",Map.of("auth_service_reached",reached));
            }
        }
        private void auth() {
            synchronized(IngressEvidence.this) {
                authAttempted=true;
                if(unknown||completed||!observed||authObserved||closed)throw new IllegalStateException("B3_AUTH_ADMISSION");
                write("AUTH_SERVICE_REACHED",Map.of());authObserved=true;
            }
        }
        private Receipt(RequestTelemetryContext context,UUID attempt,int index,UUID transport,String token) {
            this.context=context;this.attempt=attempt;this.index=index;this.transport=transport;this.token=token;
        }
        private void ingress(String observedToken) {
            synchronized(IngressEvidence.this) {
                if(unknown||completed||closed||observed||!token.equals(observedToken)||!scope.tenantId().equals(context.researchSnapshot().tenantId())||clock.instant().isBefore(scope.start())||!clock.instant().isBefore(scope.end()))
                    throw new IllegalStateException("B3_INGRESS_ADMISSION");
                write("INGRESS",Map.of());observed=true;
            }
        }
        private void created(String source,UUID id,String payload) {
            synchronized(IngressEvidence.this) {
                if(unknown||completed||!observed||closed||!Set.of("AUTH","HTTP_REQUEST","HTTP_RESPONSE").contains(source))
                    throw new IllegalStateException("B3_EVENT_ADMISSION");
                var node=new ObjectMapper().readTree(payload);
                String key=source+":"+id;
                String eventTime=node.path("event_time").asText();
                String observation=source.equals("AUTH")?node.path("payload").path("auth_event_type").asText():source;
                if(!eventTime.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{6}Z")
                        ||!Set.of("HTTP_REQUEST","HTTP_RESPONSE","AUTHENTICATION_ATTEMPT","AUTHENTICATION_FAILURE","AUTHENTICATION_SUCCESS","SESSION_CREATED","TOKEN_ISSUED","TOKEN_REFRESHED","TOKEN_REVOKED").contains(observation))
                    throw new IllegalStateException("B3_EVENT_FIELDS");
                var time=java.time.Instant.parse(eventTime);
                if(time.isBefore(scope.start())||!time.isBefore(scope.end()))throw new IllegalStateException("B3_EVENT_TIME");
                if(events.size()>=4096||events.contains(key)||!id.toString().equals(node.path("event_id").asText())
                        ||!source.equals(node.path("telemetry_source").asText())
                        ||!context.requestId().equals(node.path("correlation").path("request_id").asText())
                        ||!scope.tenantId().toString().equals(node.path("correlation").path("tenant_id").asText()))
                    throw new IllegalStateException("B3_EVENT_BINDING");
                events.add(key);
                try {
                    write("EVENT_CREATED",Map.of("telemetry_source",source,"event_id",id.toString(),
                        "wire_sha256",HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(payload.getBytes(StandardCharsets.UTF_8))),
                        "event_time",eventTime,"observation",observation));
                } catch(java.security.NoSuchAlgorithmException impossible) { throw new IllegalStateException("B3_HASH_UNAVAILABLE"); }
            }
        }
        private void stored(String source,UUID id,UUID run) {
            synchronized(IngressEvidence.this) {
                if(completed) {
                    unknown=true;
                    write("SOURCE_UNKNOWN",Map.of());
                    throw new IllegalStateException("D1_WRITE_AFTER_COMPLETION");
                }
                if(unknown||!scope.runId().equals(run)||!events.contains(source+":"+id))throw new IllegalStateException("B3_STORE_BINDING");
                write("OUTBOX_INSERT_RETURNED",Map.of("telemetry_source",source,"event_id",id.toString()));
                if(!TransactionSynchronizationManager.isActualTransactionActive()||!TransactionSynchronizationManager.isSynchronizationActive()) {
                    transaction(source,id,"UNKNOWN");return;
                }
                TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                    @Override public void afterCompletion(int status) {
                        transaction(source,id,status==STATUS_COMMITTED?"COMMITTED":status==STATUS_ROLLED_BACK?"ROLLED_BACK":"UNKNOWN");
                    }
                });
            }
        }
        private void transaction(String source,UUID id,String outcome) {
            synchronized(IngressEvidence.this) {
                if(unknown)return;
                try { write("OUTBOX_TX",Map.of("telemetry_source",source,"event_id",id.toString(),"outcome",outcome)); }
                catch(RuntimeException failure) {
                    if(!context.d1Selected())throw failure;
                    context.markUnavailable("d1_admission","D1_SOURCE_UNAVAILABLE");
                }
            }
        }
        private void write(String phase,Map<String,Object> data) {
            var snapshot=context.d1Selected()?context.researchSnapshot():context.snapshot();
            Map<String,Object> row=new HashMap<>();
            row.put("schema_version",VERSION);row.put("phase",phase);row.put("data",data);
            row.put("run_id",scope.runId().toString());row.put("tenant_id",scope.tenantId().toString());
            row.put("scope_sha256",scope.scopeSha256());row.put("attempt_id",attempt.toString());row.put("attempt_index",index);
            row.put("transport_id",transport.toString());row.put("join_token",token);row.put("ingress_id",ingress.toString());
            row.put("request_id",context.requestId());row.put("account_key",snapshot.accountKey()==null?null:snapshot.accountKey().value());
            row.put("source_id",snapshot.sourceId()==null?null:snapshot.sourceId().value());
            row.put("at",new DateTimeFormatterBuilder().appendInstant(6).toFormatter().format(clock.instant()));
            try {
                if(!journal.append(row))throw new IllegalStateException("B3_RECEIPT_UNAVAILABLE");
            } catch(RuntimeException failure) {unknown=true;closed=true;throw failure;}
        }
        @Override public String toString() { return "Receipt[RESTRICTED]"; }
        public boolean belongsTo(RequestTelemetryContext value) { return context==value; }
    }
}
