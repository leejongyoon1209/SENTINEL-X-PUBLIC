package io.sentinelx.nexushr.auth.telemetry.v2;

import static io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2TestSupport.pseudonymizer;
import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class AuthenticationTelemetryEnricherTests {
    private final AuthenticationTelemetryEnricher enricher =
            new AuthenticationTelemetryEnricher(pseudonymizer());

    @Test
    void failedOrUnknownLoginHasAccountKeyButNoFabricatedActorOrTenant() {
        RequestTelemetryContext context = context();
        enricher.attemptedAccount(context, null, "unknown@example.test");
        var snapshot = context.snapshot();
        assertThat(snapshot.accountKey()).isNotNull();
        assertThat(snapshot.actorId()).isNull();
        assertThat(snapshot.tenantId()).isNull();
        assertThat(snapshot.toString()).doesNotContain("unknown@example.test");
        assertThat(new tools.jackson.databind.ObjectMapper().writeValueAsString(snapshot))
                .doesNotContain("unknown@example.test");
    }

    @Test
    void successfulLoginEnrichesDistinctTenantScopedActorAndTrustedSession() {
        UUID tenant = UUID.fromString("10000000-0000-4000-8000-000000000001");
        UUID actor = UUID.fromString("20000000-0000-4000-8000-000000000001");
        UUID session = UUID.fromString("30000000-0000-4000-8000-000000000001");
        RequestTelemetryContext context = context();
        enricher.attemptedAccount(context, tenant, "alice@example.test");
        enricher.verifiedActor(context, tenant, actor, session);
        var snapshot = context.snapshot();
        assertThat(snapshot.tenantId()).isEqualTo(tenant);
        assertThat(snapshot.sessionId()).isEqualTo(session);
        assertThat(snapshot.actorType()).isEqualTo("HUMAN");
        assertThat(snapshot.actorId().value()).isNotEqualTo(snapshot.accountKey().value());

        UUID otherTenant = UUID.fromString("10000000-0000-4000-8000-000000000002");
        RequestTelemetryContext other = context();
        enricher.verifiedActor(other, otherTenant, actor, null);
        assertThat(other.snapshot().actorId().value()).isNotEqualTo(snapshot.actorId().value());
    }

    private static RequestTelemetryContext context() {
        return new RequestTelemetryContext("0".repeat(32), RequestIdOrigin.APPLICATION_GENERATED,
                Instant.parse("2026-10-01T00:00:00Z"), "nexus-hr");
    }
}
