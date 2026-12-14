package io.sentinelx.nexushr.event;

import static org.assertj.core.api.Assertions.assertThat;

import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SpecVersion;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class SecurityEventContractTests {
    @Test
    void representativeGeneratedEventValidatesAgainstSharedEnvelopeAndContainsNoSecrets() throws Exception {
        var properties = new SecurityEventProperties(
                "sentinel.app.security", "test", "test-only-correlation-secret-with-at-least-32-bytes", "v1");
        var factory = new SecurityEventFactory(properties, new AccountCorrelationService(properties),
                Clock.fixed(Instant.parse("2026-08-07T00:00:00Z"), ZoneOffset.UTC));
        var event = factory.authenticationSuccess(
                "40000000-0000-0000-0000-000000000001",
                "20000000-0000-0000-0000-000000000001",
                "30000000-0000-0000-0000-000000000001",
                "synthetic.user@example.test",
                "192.0.2.10",
                "request-contract-test",
                "EMPLOYEE");

        String serialized = JsonMapper.builder().findAndAddModules().build().writeValueAsString(event);
        Path schemaPath = Path.of("packages", "event-schemas", "schemas", "common-event-envelope.schema.json");
        if (!Files.exists(schemaPath)) {
            schemaPath = Path.of("..", "..", "packages", "event-schemas", "schemas", "common-event-envelope.schema.json");
        }
        var jackson2 = new com.fasterxml.jackson.databind.ObjectMapper();
        var schemaNode = jackson2.readTree(Files.readString(schemaPath));
        var eventNode = jackson2.readTree(serialized);
        var schema = JsonSchemaFactory.getInstance(SpecVersion.VersionFlag.V202012).getSchema(schemaNode);

        assertThat(schema.validate(eventNode)).isEmpty();
        assertThat(serialized)
                .doesNotContain("synthetic.user@example.test", "password", "access_token", "refresh_token",
                        "signing-secret", properties.correlationSecret())
                .contains("\"schema_version\":2")
                .contains("\"request_id\":\"request-contract-test\"")
                .contains("\"source_ip\":\"192.0.2.10\"")
                .contains("\"authentication_result\":\"SUCCESS\"")
                .contains("\"account_correlation_key_version\":\"v1\"");
    }
}
