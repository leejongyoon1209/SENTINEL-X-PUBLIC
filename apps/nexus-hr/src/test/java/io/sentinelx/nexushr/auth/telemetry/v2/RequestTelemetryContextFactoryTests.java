package io.sentinelx.nexushr.auth.telemetry.v2;

import static io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2TestSupport.keyProvider;
import static io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2TestSupport.properties;
import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class RequestTelemetryContextFactoryTests {
    @Test
    void normalizedRawAddressIsReplacedByPseudonymBeforeContextExposure() {
        TelemetryV2Properties properties = properties();
        ObjectMapper mapper = new ObjectMapper();
        TelemetryPseudonymizer pseudonymizer = new TelemetryPseudonymizer(
                keyProvider(properties), properties, mapper);
        RequestTelemetryContextFactory factory = new RequestTelemetryContextFactory(
                Clock.fixed(Instant.parse("2026-10-01T00:00:00Z"), ZoneOffset.UTC),
                properties, pseudonymizer);
        RequestTelemetryContext context = factory.create(
                "0".repeat(32), RequestIdOrigin.APPLICATION_GENERATED, Optional.of("192.0.2.44"));
        String serialized = mapper.writeValueAsString(context.snapshot());
        assertThat(context.snapshot().sourceId().value()).matches("^[0-9a-f]{64}$");
        assertThat(serialized).doesNotContain("192.0.2.44");
    }

    @Test
    void invalidSourceAndDisabledPseudonymizationRemainExplicitlyUnavailable() {
        TelemetryV2Properties disabled = new TelemetryV2Properties(
                false, "test", "boundary", "nexus-hr", null, null, null, null);
        TelemetryPseudonymizer pseudonymizer = new TelemetryPseudonymizer(
                keyProvider(disabled), disabled, new ObjectMapper());
        RequestTelemetryContextFactory factory = new RequestTelemetryContextFactory(
                Clock.systemUTC(), disabled, pseudonymizer);
        assertThat(factory.create("0".repeat(32), RequestIdOrigin.APPLICATION_GENERATED, Optional.empty())
                .snapshot().unavailable()).containsEntry("source_id", "INVALID_SOURCE_ADDRESS");
        assertThat(factory.create("1".repeat(32), RequestIdOrigin.APPLICATION_GENERATED, Optional.of("192.0.2.1"))
                .snapshot().unavailable()).containsEntry("source_id", "PSEUDONYMIZATION_DISABLED");
    }
}
