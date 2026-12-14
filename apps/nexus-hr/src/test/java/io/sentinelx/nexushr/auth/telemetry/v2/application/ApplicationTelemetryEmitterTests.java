package io.sentinelx.nexushr.auth.telemetry.v2.application;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.sentinelx.nexushr.auth.telemetry.v2.RequestIdOrigin;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContextHolder;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class ApplicationTelemetryEmitterTests {
    private static final UUID RUN = UUID.fromString("90000000-0000-4000-8000-000000000006");
    private static final Instant NOW = Instant.parse("2026-10-06T00:00:00Z");
    private final ApplicationTelemetryDurabilityService durability = mock(ApplicationTelemetryDurabilityService.class);
    private final ApplicationTelemetryProperties properties = new ApplicationTelemetryProperties(
            true, RUN, ApplicationTelemetryProperties.TOPIC, false, Duration.ofSeconds(1),
            Duration.ofSeconds(5), 3, 10);
    private final ApplicationTelemetryEmitter emitter = new ApplicationTelemetryEmitter(
            properties, durability, Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void terminalGuardEmitsExactlyOneControlledOutcome() {
        when(durability.persist(any(), any())).thenReturn(UUID.randomUUID());
        var context = context();
        try (var ignored = RequestTelemetryContextHolder.open(context)) {
            var operation = emitter.currentIdentity();
            operation.notFound();
            operation.applicationError();
        }

        verify(durability).recordStarted(any(), any(),
                org.mockito.ArgumentMatchers.eq("READ_CURRENT_IDENTITY"),
                org.mockito.ArgumentMatchers.eq("IDENTITY_PROFILE"), any());
        verify(durability, times(1)).persist(any(), any());
        verify(durability, times(1)).recordTerminal(any(), any(), any());
    }

    @Test void localCatalogUsesItsOwnControlledActionAndResource() {
        when(durability.persist(any(), any())).thenReturn(UUID.randomUUID());
        try (var ignored = RequestTelemetryContextHolder.open(context())) {
            emitter.localCatalogRead().completed();
        }
        verify(durability).recordStarted(any(), any(),
                org.mockito.ArgumentMatchers.eq("READ_LOCAL_CATALOG"),
                org.mockito.ArgumentMatchers.eq("SYNTHETIC_CATALOG"), any());
    }

    @Test
    void telemetryPersistenceFailureDoesNotChangeApplicationControlFlow() {
        org.mockito.Mockito.doThrow(new RuntimeException("synthetic persistence failure"))
                .when(durability).recordStarted(any(), any(), any(), any(), any());
        when(durability.persist(any(), any())).thenThrow(new RuntimeException("synthetic persistence failure"));

        assertThatCode(() -> {
            try (var ignored = RequestTelemetryContextHolder.open(context())) {
                emitter.currentIdentity().completed();
            }
        }).doesNotThrowAnyException();
    }

    private static RequestTelemetryContext context() {
        return new RequestTelemetryContext("0123456789abcdef0123456789abcdef",
                RequestIdOrigin.APPLICATION_GENERATED, NOW, "nexus-hr");
    }
}
