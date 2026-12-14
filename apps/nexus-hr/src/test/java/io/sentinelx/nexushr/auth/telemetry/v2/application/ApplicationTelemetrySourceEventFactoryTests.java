package io.sentinelx.nexushr.auth.telemetry.v2.application;

import static org.assertj.core.api.Assertions.assertThat;

import io.sentinelx.nexushr.auth.telemetry.v2.PseudonymDomain;
import io.sentinelx.nexushr.auth.telemetry.v2.PseudonymIdentifier;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestIdOrigin;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2Properties;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class ApplicationTelemetrySourceEventFactoryTests {
    private static final UUID OPERATION = UUID.fromString("40000000-0000-4000-8000-000000000001");
    private final ObjectMapper mapper = new ObjectMapper();
    private final TelemetryV2Properties properties = new TelemetryV2Properties(
            false, "test", "boundary", "nexus-hr",
            new TelemetryV2Properties.DomainKey("", "source-v2", "epoch-1"),
            new TelemetryV2Properties.DomainKey("", "actor-v2", "epoch-1"),
            new TelemetryV2Properties.DomainKey("", "account-v2", "epoch-1"), null);
    private final ApplicationTelemetrySourceEventFactory factory =
            new ApplicationTelemetrySourceEventFactory(mapper, properties);

    @Test
    void createsControlledPrivacySafeSemanticEventWithVerifiedCorrelation() throws Exception {
        var context = context();
        context.enrichTenant(UUID.fromString("20000000-0000-4000-8000-000000000001"));
        context.enrichActor(identifier(PseudonymDomain.ACTOR, "a", "actor-v2"), "EMPLOYEE");
        context.enrichAccount(identifier(PseudonymDomain.ACCOUNT, "b", "account-v2"));
        context.enrichSource(identifier(PseudonymDomain.SOURCE, "c", "source-v2"));
        context.enrichSession(UUID.fromString("30000000-0000-4000-8000-000000000001"));

        var event = factory.create(context, new ApplicationTelemetryObservation(
                OPERATION, "READ_CURRENT_IDENTITY", "IDENTITY_PROFILE", "ALLOWED", "COMPLETED",
                null, null, Instant.parse("2026-10-06T00:00:01.123456Z")));
        var json = mapper.readTree(event.payload());

        assertThat(json.path("source_schema_name").asText()).isEqualTo("sentinel.telemetry.source.application");
        assertThat(json.path("source_schema_version").asText()).isEqualTo("2.0.0");
        assertThat(json.at("/correlation/request_id").asText()).isEqualTo("0123456789abcdef0123456789abcdef");
        assertThat(json.at("/correlation/operation_id").asText()).isEqualTo(OPERATION.toString());
        assertThat(json.at("/payload/action").asText()).isEqualTo("READ_CURRENT_IDENTITY");
        assertThat(json.at("/payload/resource_class").asText()).isEqualTo("IDENTITY_PROFILE");
        assertThat(json.at("/payload/authorization_outcome").asText()).isEqualTo("ALLOWED");
        assertThat(json.at("/payload/business_outcome").asText()).isEqualTo("COMPLETED");
        assertThat(event.payload()).doesNotContain(
                "private@example.test", "raw-secret", "Authorization", "Cookie", "query", "body",
                "exception", "stack", "employee_id", "department_id");
    }

    @Test
    void absentVerifiedIdentityRemainsNullForNotFound() throws Exception {
        var event = factory.create(context(), new ApplicationTelemetryObservation(
                OPERATION, "READ_CURRENT_IDENTITY", "IDENTITY_PROFILE", "ALLOWED", "FAILED",
                null, "IDENTITY_NOT_FOUND", Instant.parse("2026-10-06T00:00:01Z")));
        var json = mapper.readTree(event.payload());

        assertThat(json.at("/correlation/actor_id").isNull()).isTrue();
        assertThat(json.at("/correlation/session_id").isNull()).isTrue();
        assertThat(json.at("/payload/error_category").asText()).isEqualTo("IDENTITY_NOT_FOUND");
    }

    private static RequestTelemetryContext context() {
        return new RequestTelemetryContext("0123456789abcdef0123456789abcdef",
                RequestIdOrigin.APPLICATION_GENERATED, Instant.parse("2026-10-06T00:00:00Z"), "nexus-hr");
    }

    private static PseudonymIdentifier identifier(PseudonymDomain domain, String value, String version) {
        return new PseudonymIdentifier(domain, value.repeat(64), version, "epoch-1");
    }
}
