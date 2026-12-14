package io.sentinelx.nexushr.auth.telemetry.v2.publication;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sentinelx.nexushr.auth.telemetry.v2.PseudonymDomain;
import io.sentinelx.nexushr.auth.telemetry.v2.PseudonymIdentifier;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestIdOrigin;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class AuthTelemetrySourceEventFactoryTests {
    private static final Instant NOW=Instant.parse("2026-10-01T01:02:03.123456Z");
    private static final String REQUEST="0123456789abcdef0123456789abcdef";
    private static final String VALUE="a".repeat(64);
    private final ObjectMapper mapper=new ObjectMapper();
    private final TelemetryV2Properties properties=properties("epoch-1");

    @Test void createsPrivacySafeFrozenAuthObservation() {
        RequestTelemetryContext context=context("epoch-1");
        String json=new AuthTelemetrySourceEventFactory(mapper,Clock.fixed(NOW,ZoneOffset.UTC),properties)
                .create(context,AuthTelemetryObservation.success("AUTHENTICATION_SUCCESS","PASSWORD","EMPLOYEE"))
                .payload();
        var root=mapper.readTree(json);
        assertThat(root.path("event_time").asText()).isEqualTo("2026-10-01T01:02:03.123456Z");
        assertThat(root.path("correlation").path("request_id").asText()).isEqualTo(REQUEST);
        assertThat(root.path("payload").path("auth_result").asText()).isEqualTo("SUCCESS");
        assertThat(json).doesNotContain("person@example", "192.0.2.44", "password", "Bearer");
        assertThat(root.path("correlation").path("account_key").asText()).hasSize(64);
    }

    @Test void failedAuthDoesNotFabricateActorOrSession() {
        RequestTelemetryContext context=new RequestTelemetryContext(REQUEST,RequestIdOrigin.EDGE_GENERATED,NOW,"nexus-hr");
        context.enrichSource(id(PseudonymDomain.SOURCE,"epoch-1"));
        String json=new AuthTelemetrySourceEventFactory(mapper,Clock.fixed(NOW,ZoneOffset.UTC),properties)
                .create(context,AuthTelemetryObservation.failure("BAD_CREDENTIALS")).payload();
        var correlation=mapper.readTree(json).path("correlation");
        assertThat(correlation.path("actor_id").isNull()).isTrue();
        assertThat(correlation.path("session_id").isNull()).isTrue();
    }

    @Test void epochMismatchFailsClosed() {
        assertThatThrownBy(()->new AuthTelemetrySourceEventFactory(mapper,Clock.fixed(NOW,ZoneOffset.UTC),properties)
                .create(context("other-epoch"),AuthTelemetryObservation.attempt()))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("epoch mismatch");
    }

    private static RequestTelemetryContext context(String epoch){
        RequestTelemetryContext c=new RequestTelemetryContext(REQUEST,RequestIdOrigin.EDGE_GENERATED,NOW,"nexus-hr");
        c.enrichTenant(UUID.fromString("20000000-0000-4000-8000-000000000001"));
        c.enrichSource(id(PseudonymDomain.SOURCE,epoch)); c.enrichAccount(id(PseudonymDomain.ACCOUNT,epoch));
        return c;
    }
    private static PseudonymIdentifier id(PseudonymDomain domain,String epoch){return new PseudonymIdentifier(domain,VALUE,domain.name().toLowerCase()+"-v2",epoch);}
    private static TelemetryV2Properties properties(String epoch){var source=new TelemetryV2Properties.DomainKey("", "source-v2",epoch);var actor=new TelemetryV2Properties.DomainKey("","actor-v2",epoch);var account=new TelemetryV2Properties.DomainKey("","account-v2",epoch);var instance=new TelemetryV2Properties.DomainKey("","instance-v2",epoch);return new TelemetryV2Properties(true,"test","ingress","nexus-hr",source,actor,account,instance);}
}
