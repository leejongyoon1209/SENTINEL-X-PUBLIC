package io.sentinelx.nexushr.auth.telemetry.v2;

import io.sentinelx.nexushr.auth.security.TokenProperties;
import io.sentinelx.nexushr.event.SecurityEventProperties;
import java.time.Duration;
import java.util.Base64;
import tools.jackson.databind.ObjectMapper;

final class TelemetryV2TestSupport {
    private TelemetryV2TestSupport() {}

    static TelemetryV2Properties properties() {
        return properties(1, "epoch-001");
    }

    static TelemetryV2Properties properties(int keyOffset, String epoch) {
        return new TelemetryV2Properties(true, "test", "test-app-ingress", "nexus-hr",
                key(keyOffset, "source-v2", epoch),
                key(keyOffset + 1, "actor-v2", epoch),
                key(keyOffset + 2, "account-v2", epoch),
                key(keyOffset + 3, "instance-v2", epoch));
    }

    static TelemetryPseudonymizer pseudonymizer() {
        TelemetryV2Properties properties = properties();
        return new TelemetryPseudonymizer(
                keyProvider(properties), properties, new ObjectMapper());
    }

    static ConfiguredPseudonymKeyProvider keyProvider(TelemetryV2Properties properties) {
        return keyProvider(
                properties,
                "distinct-test-jwt-signing-secret-at-least-32-bytes",
                "distinct-test-legacy-correlation-secret-at-least-32-bytes");
    }

    static ConfiguredPseudonymKeyProvider keyProvider(
            TelemetryV2Properties properties, String jwtSecret, String legacyCorrelationSecret) {
        return new ConfiguredPseudonymKeyProvider(
                properties,
                new TokenProperties("test-issuer", "test-audience", jwtSecret,
                        Duration.ofMinutes(10), Duration.ofDays(7)),
                new SecurityEventProperties("topic", "test", legacyCorrelationSecret, "v1"));
    }

    static TelemetryV2Properties.DomainKey key(int value, String version, String epoch) {
        byte[] bytes = new byte[32];
        java.util.Arrays.fill(bytes, (byte) value);
        return new TelemetryV2Properties.DomainKey(
                Base64.getEncoder().encodeToString(bytes), version, epoch);
    }
}
