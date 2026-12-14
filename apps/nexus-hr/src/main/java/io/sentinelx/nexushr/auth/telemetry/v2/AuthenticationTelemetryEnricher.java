package io.sentinelx.nexushr.auth.telemetry.v2;

import java.util.UUID;
import java.util.Optional;
import org.springframework.stereotype.Component;

@Component
public final class AuthenticationTelemetryEnricher {
    private final TelemetryPseudonymizer pseudonymizer;

    public AuthenticationTelemetryEnricher(TelemetryPseudonymizer pseudonymizer) {
        this.pseudonymizer = pseudonymizer;
    }

    public void attemptedAccount(RequestTelemetryContext context, UUID tenantId, String normalizedIdentifier) {
        if (context == null) return;
        if (tenantId != null) context.enrichTenant(tenantId);
        Optional<PseudonymIdentifier> account;
        try {
            account = pseudonymizer.account(tenantId, normalizedIdentifier);
        } catch (RuntimeException exception) {
            context.markUnavailable("account_key", "PSEUDONYMIZATION_FAILED");
            return;
        }
        account.ifPresentOrElse(context::enrichAccount,
                () -> context.markUnavailable("account_key", "PSEUDONYMIZATION_DISABLED"));
    }

    public void verifiedActor(RequestTelemetryContext context, UUID tenantId, UUID actorId, UUID sessionId) {
        if (context == null) return;
        context.enrichTenant(tenantId);
        Optional<PseudonymIdentifier> actor;
        try {
            actor = pseudonymizer.actor(tenantId, "HUMAN", actorId);
        } catch (RuntimeException exception) {
            context.markUnavailable("actor_id", "PSEUDONYMIZATION_FAILED");
            if (sessionId != null) context.enrichSession(sessionId);
            return;
        }
        actor.ifPresentOrElse(value -> context.enrichActor(value, "HUMAN"),
                () -> context.markUnavailable("actor_id", "PSEUDONYMIZATION_DISABLED"));
        if (sessionId != null) context.enrichSession(sessionId);
    }
}
