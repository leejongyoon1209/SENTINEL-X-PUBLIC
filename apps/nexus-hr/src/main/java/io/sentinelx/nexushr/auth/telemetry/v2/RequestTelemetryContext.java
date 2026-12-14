package io.sentinelx.nexushr.auth.telemetry.v2;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

public final class RequestTelemetryContext {
    private final String requestId;
    private final RequestIdOrigin requestIdOrigin;
    private final Instant requestStartTime;
    private final String serviceId;
    private final AtomicReference<State> state = new AtomicReference<>(State.empty());
    private io.sentinelx.nexushr.auth.telemetry.v2.evidence.IngressEvidence.Receipt ingressReceipt;
    private volatile boolean d1Selected;
    private volatile boolean researchQuarantined;
    public void quarantineResearch() { researchQuarantined=true; }
    public boolean researchQuarantined() { return researchQuarantined; }
    public void selectD1Admission() { d1Selected=true; }
    public boolean d1Selected() { return d1Selected; }
    private UUID researchTenant;
    private PseudonymIdentifier researchAccount;
    public synchronized void bindResearchEvidence(UUID tenant, PseudonymIdentifier account) {
        if(researchTenant!=null)throw new IllegalStateException("D1_DUPLICATE_BINDING");
        researchTenant=java.util.Objects.requireNonNull(tenant);
        researchAccount=java.util.Objects.requireNonNull(account);
    }
    /** Evidence-only fallback; never used by authentication or event factories. */
    public synchronized Snapshot researchSnapshot() {
        Snapshot value=snapshot();
        return new Snapshot(value.requestId(),value.requestIdOrigin(),value.requestStartTime(),
                value.tenantId()==null?researchTenant:value.tenantId(),value.actorId(),value.actorType(),
                value.accountKey()==null?researchAccount:value.accountKey(),value.sessionId(),value.sourceId(),
                value.serviceId(),value.traceId(),value.unavailable());
    }
    public synchronized boolean researchBindingMatches() {
        Snapshot value=snapshot();
        return researchTenant!=null&&(value.tenantId()==null||researchTenant.equals(value.tenantId()))
                &&(value.accountKey()==null||researchAccount.equals(value.accountKey()));
    }
    public synchronized String researchBindingMismatch() {
        Snapshot value=snapshot();
        if(researchTenant==null)return "D1_MISSING_AUTHORIZED_CONTEXT";
        if(value.tenantId()!=null&&!researchTenant.equals(value.tenantId()))return "D1_TENANT_MISMATCH";
        if(value.accountKey()!=null&&!researchAccount.equals(value.accountKey())) {
            if(!researchAccount.keyVersion().equals(value.accountKey().keyVersion())
                    ||!researchAccount.keyEpoch().equals(value.accountKey().keyEpoch()))return "D1_EPOCH_MISMATCH";
            return "D1_ACCOUNT_MISMATCH";
        }
        return null;
    }
    public synchronized void attachIngressReceipt(io.sentinelx.nexushr.auth.telemetry.v2.evidence.IngressEvidence.Receipt receipt) {
        if(ingressReceipt!=null||!receipt.belongsTo(this))throw new IllegalStateException("B3_DUPLICATE_ENROLLMENT");
        ingressReceipt=java.util.Objects.requireNonNull(receipt);
    }
    public synchronized io.sentinelx.nexushr.auth.telemetry.v2.evidence.IngressEvidence.Receipt ingressReceipt() { return ingressReceipt; }

    public RequestTelemetryContext(
            String requestId, RequestIdOrigin requestIdOrigin, Instant requestStartTime, String serviceId) {
        this.requestId = requestId;
        this.requestIdOrigin = requestIdOrigin;
        this.requestStartTime = requestStartTime;
        this.serviceId = serviceId;
    }

    public String requestId() { return requestId; }
    public RequestIdOrigin requestIdOrigin() { return requestIdOrigin; }
    public Instant requestStartTime() { return requestStartTime; }
    public String serviceId() { return serviceId; }
    public Snapshot snapshot() {
        State current = state.get();
        return new Snapshot(requestId, requestIdOrigin, requestStartTime, current.tenantId(), current.actorId(),
                current.actorType(), current.accountKey(), current.sessionId(), current.sourceId(), serviceId,
                current.traceId(), current.unavailable());
    }

    public void enrichTenant(UUID value) {
        update(current -> current.withTenant(sameOrEmpty(current.tenantId(), value, "tenant_id")));
    }

    public void enrichSource(PseudonymIdentifier value) {
        requireDomain(value, PseudonymDomain.SOURCE);
        update(current -> current.withSource(sameOrEmpty(current.sourceId(), value, "source_id")));
    }

    public void enrichAccount(PseudonymIdentifier value) {
        requireDomain(value, PseudonymDomain.ACCOUNT);
        update(current -> current.withAccount(sameOrEmpty(current.accountKey(), value, "account_key")));
    }

    public void enrichActor(PseudonymIdentifier value, String actorType) {
        requireDomain(value, PseudonymDomain.ACTOR);
        if (actorType == null || actorType.isBlank()) throw new IllegalArgumentException("actor type is required");
        update(current -> current.withActor(
                sameOrEmpty(current.actorId(), value, "actor_id"),
                sameOrEmpty(current.actorType(), actorType, "actor_type")));
    }

    public void enrichSession(UUID value) {
        update(current -> current.withSession(sameOrEmpty(current.sessionId(), value, "session_id")));
    }

    public void markUnavailable(String field, String controlledReason) {
        if (field == null || !field.matches("^[a-z][a-z0-9_]{0,63}$")
                || controlledReason == null || !controlledReason.matches("^[A-Z][A-Z0-9_]{0,63}$")) {
            throw new IllegalArgumentException("invalid correlation availability metadata");
        }
        update(current -> current.withUnavailable(field, controlledReason));
    }

    private synchronized void update(java.util.function.UnaryOperator<State> operation) {
        State previous;
        State next;
        do {
            previous = state.get();
            next = operation.apply(previous);
        } while (!state.compareAndSet(previous, next));
    }

    private static <T> T sameOrEmpty(T existing, T proposed, String field) {
        if (proposed == null) return existing;
        if (existing != null && !existing.equals(proposed)) {
            throw new IllegalStateException("request telemetry context field cannot be replaced: " + field);
        }
        return proposed;
    }

    private static void requireDomain(PseudonymIdentifier value, PseudonymDomain expected) {
        if (value == null || value.domain() != expected) throw new IllegalArgumentException("pseudonym domain mismatch");
    }

    @Override
    public String toString() {
        return "RequestTelemetryContext[requestId=" + requestId + ", origin=" + requestIdOrigin
                + ", serviceId=" + serviceId + "]";
    }

    public record Snapshot(
            String requestId,
            RequestIdOrigin requestIdOrigin,
            Instant requestStartTime,
            UUID tenantId,
            PseudonymIdentifier actorId,
            String actorType,
            PseudonymIdentifier accountKey,
            UUID sessionId,
            PseudonymIdentifier sourceId,
            String serviceId,
            String traceId,
            Map<String, String> unavailable) {}

    private record State(
            UUID tenantId,
            PseudonymIdentifier actorId,
            String actorType,
            PseudonymIdentifier accountKey,
            UUID sessionId,
            PseudonymIdentifier sourceId,
            String traceId,
            Map<String, String> unavailable) {
        static State empty() { return new State(null, null, null, null, null, null, null, Map.of()); }
        State withTenant(UUID value) { return new State(value, actorId, actorType, accountKey, sessionId, sourceId, traceId, unavailable); }
        State withSource(PseudonymIdentifier value) { return new State(tenantId, actorId, actorType, accountKey, sessionId, value, traceId, unavailable); }
        State withAccount(PseudonymIdentifier value) { return new State(tenantId, actorId, actorType, value, sessionId, sourceId, traceId, unavailable); }
        State withActor(PseudonymIdentifier value, String type) { return new State(tenantId, value, type, accountKey, sessionId, sourceId, traceId, unavailable); }
        State withSession(UUID value) { return new State(tenantId, actorId, actorType, accountKey, value, sourceId, traceId, unavailable); }
        State withUnavailable(String field, String reason) {
            java.util.HashMap<String, String> copy = new java.util.HashMap<>(unavailable);
            copy.put(field, reason);
            return new State(tenantId, actorId, actorType, accountKey, sessionId, sourceId, traceId, Map.copyOf(copy));
        }
    }
}
