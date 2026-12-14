package io.sentinelx.nexushr.auth.telemetry.v2;

import static io.sentinelx.nexushr.auth.telemetry.v2.TelemetryV2TestSupport.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sentinelx.nexushr.event.AccountCorrelationService;
import io.sentinelx.nexushr.event.SecurityEventProperties;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class TelemetryPseudonymizerTests {
    @Test
    void sameDomainAndScopeAreDeterministicAndPrivacySafe() {
        TelemetryPseudonymizer pseudonymizer = pseudonymizer();
        PseudonymIdentifier first = pseudonymizer.source("192.0.2.44").orElseThrow();
        PseudonymIdentifier second = pseudonymizer.source("192.0.2.44").orElseThrow();
        assertThat(first).isEqualTo(second);
        assertThat(first.value()).matches("^[0-9a-f]{64}$").doesNotContain("192.0.2.44");
        assertThat(first.toString()).doesNotContain(first.value(), "192.0.2.44");
    }

    @Test
    void purposeKeyAndEpochSeparationChangePseudonyms() {
        UUID tenant = UUID.fromString("10000000-0000-4000-8000-000000000001");
        UUID actor = UUID.fromString("20000000-0000-4000-8000-000000000001");
        TelemetryPseudonymizer first = pseudonymizer();
        TelemetryV2Properties changedKeyProperties = properties(20, "epoch-001");
        TelemetryPseudonymizer changedKey = new TelemetryPseudonymizer(
                keyProvider(changedKeyProperties), changedKeyProperties, new ObjectMapper());
        TelemetryV2Properties changedEpochProperties = properties(1, "epoch-002");
        TelemetryPseudonymizer changedEpoch = new TelemetryPseudonymizer(
                keyProvider(changedEpochProperties), changedEpochProperties,
                new ObjectMapper());
        TelemetryV2Properties changedVersionProperties = new TelemetryV2Properties(
                true, "test", "test-app-ingress", "nexus-hr",
                key(1, "source-v3", "epoch-001"), key(2, "actor-v3", "epoch-001"),
                key(3, "account-v3", "epoch-001"), key(4, "instance-v3", "epoch-001"));
        TelemetryPseudonymizer changedVersion = new TelemetryPseudonymizer(
                keyProvider(changedVersionProperties), changedVersionProperties,
                new ObjectMapper());
        String account = first.account(tenant, "alice@example.test").orElseThrow().value();
        String actorValue = first.actor(tenant, "HUMAN", actor).orElseThrow().value();
        assertThat(account)
                .isNotEqualTo(actorValue)
                .isNotEqualTo(changedKey.account(tenant, "alice@example.test").orElseThrow().value())
                .isNotEqualTo(changedEpoch.account(tenant, "alice@example.test").orElseThrow().value())
                .isNotEqualTo(changedVersion.account(tenant, "alice@example.test").orElseThrow().value());
    }

    @Test
    void datasetV2AccountKeyIsNotTheLegacyCorrelationKey() {
        UUID tenant = UUID.fromString("10000000-0000-4000-8000-000000000001");
        String normalized = "alice@example.test";
        String legacy = new AccountCorrelationService(new SecurityEventProperties(
                "topic", "test", "legacy-test-correlation-key-at-least-32-bytes", "v1"))
                .correlate(normalized);
        PseudonymIdentifier v2 = pseudonymizer().account(tenant, normalized).orElseThrow();
        assertThat(v2.value()).isNotEqualTo(legacy);
        assertThat(v2.keyVersion()).isEqualTo("account-v2");
        assertThat(v2.keyEpoch()).isEqualTo("epoch-001");
    }

    @Test
    void disabledNullAndMissingConfigurationFailClosed() {
        TelemetryV2Properties disabled = new TelemetryV2Properties(
                false, "test", "boundary", "nexus-hr", null, null, null, null);
        TelemetryPseudonymizer pseudonymizer = new TelemetryPseudonymizer(
                keyProvider(disabled), disabled, new ObjectMapper());
        assertThat(pseudonymizer.source("192.0.2.1")).isEmpty();
        assertThat(pseudonymizer.account(null, null)).isEmpty();

        TelemetryV2Properties missing = new TelemetryV2Properties(
                true, "test", "boundary", "nexus-hr", null, null, null, null);
        assertThatThrownBy(() -> keyProvider(missing))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageNotContaining("secret");
    }

    @Test
    void malformedShortAndReusedKeysAreRejectedWithoutFallback() {
        TelemetryV2Properties.DomainKey shortKey = new TelemetryV2Properties.DomainKey(
                java.util.Base64.getEncoder().encodeToString(new byte[8]), "v2", "epoch");
        TelemetryV2Properties shortProperties = new TelemetryV2Properties(
                true, "test", "boundary", "nexus-hr", shortKey, shortKey, shortKey, shortKey);
        assertThatThrownBy(() -> keyProvider(shortProperties))
                .isInstanceOf(IllegalStateException.class);

        var same = key(7, "v2", "epoch");
        TelemetryV2Properties reused = new TelemetryV2Properties(
                true, "test", "boundary", "nexus-hr", same, same, same, same);
        assertThatThrownBy(() -> keyProvider(reused))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("distinct");
        assertThat(same.toString()).contains("<redacted>").doesNotContain(same.secretBase64());

        byte[] legacyBytes = new byte[32];
        java.util.Arrays.fill(legacyBytes, (byte) 9);
        String legacySecret = new String(legacyBytes, java.nio.charset.StandardCharsets.ISO_8859_1);
        TelemetryV2Properties legacyReuse = properties(9, "epoch-001");
        assertThatThrownBy(() -> keyProvider(legacyReuse, legacySecret, "another-distinct-legacy-secret-at-least-32-bytes"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("legacy authentication keys")
                .hasMessageNotContaining(legacySecret);
    }
}
