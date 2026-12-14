package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class SystemResourceTelemetryPropertiesTests {
    @Test void acceptsOnlyFrozenCadenceCandidates() {
        UUID run = UUID.randomUUID();
        for (int seconds : new int[]{5, 10, 30}) {
            var properties = properties(run, Duration.ofSeconds(seconds));
            assertThat(properties.sampleInterval()).isEqualTo(Duration.ofSeconds(seconds));
        }
        assertThatThrownBy(() -> properties(run, Duration.ofSeconds(7)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test void enabledCollectionRequiresTrustedRunAndInstanceScope() {
        assertThatThrownBy(() -> properties(null, Duration.ofSeconds(10)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SystemResourceTelemetryProperties(true, UUID.randomUUID(), null,
                false, Duration.ofSeconds(10), "", null, null, null, 0, 0))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static SystemResourceTelemetryProperties properties(UUID run, Duration interval) {
        return new SystemResourceTelemetryProperties(true, run, null, false, interval,
                "trusted-local-instance", null, null, null, 0, 0);
    }
}
