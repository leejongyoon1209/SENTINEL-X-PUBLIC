package io.sentinelx.nexushr.auth.telemetry.v2.publication;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.Mockito.*;

import org.junit.jupiter.api.Test;

class AuthTelemetryEmitterTests {
    @Test void independentTelemetryCommitFailureDoesNotChangeAuthenticationOutcome() {
        AuthTelemetryDurabilityService durability=mock(AuthTelemetryDurabilityService.class);
        doThrow(new RuntimeException("synthetic commit failure"))
                .when(durability).independently(null,AuthTelemetryObservation.attempt());
        assertThatCode(()->new AuthTelemetryEmitter(durability)
                .independently(null,AuthTelemetryObservation.attempt())).doesNotThrowAnyException();
    }
}
