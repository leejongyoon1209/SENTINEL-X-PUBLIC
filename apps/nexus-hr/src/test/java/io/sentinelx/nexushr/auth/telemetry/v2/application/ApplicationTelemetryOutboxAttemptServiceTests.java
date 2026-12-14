package io.sentinelx.nexushr.auth.telemetry.v2.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class ApplicationTelemetryOutboxAttemptServiceTests {
    private static final Instant NOW = Instant.parse("2026-10-06T00:00:00Z");
    private static final UUID EVENT = UUID.fromString("10000000-0000-4000-8000-000000000006");
    private static final UUID RUN = UUID.fromString("90000000-0000-4000-8000-000000000006");
    private final ApplicationTelemetryOutboxRepository repository = mock(ApplicationTelemetryOutboxRepository.class);
    private final ApplicationTelemetryOutboxTransport transport = mock(ApplicationTelemetryOutboxTransport.class);
    private final ApplicationTelemetryProperties properties = new ApplicationTelemetryProperties(
            true, RUN, ApplicationTelemetryProperties.TOPIC, true, Duration.ofSeconds(1),
            Duration.ofSeconds(5), 3, 10);

    @Test
    void sendFailureLeavesStoredIdentityPayloadAndHashRetryableThenSameEventSucceeds() {
        var first = pending(0);
        var retry = pending(1);
        when(repository.lock(EVENT)).thenReturn(Optional.of(first), Optional.of(retry));
        doThrow(new ApplicationTelemetryPublicationException(new RuntimeException("synthetic unavailable")))
                .doNothing().when(transport).publish(any());

        service().publish(EVENT);
        service().publish(EVENT);

        var order = inOrder(transport, repository);
        order.verify(transport).publish(first);
        order.verify(repository).failed(EVENT, NOW, NOW.plusSeconds(5), false);
        order.verify(transport).publish(retry);
        order.verify(repository).published(EVENT, NOW);
        assertThat(retry.eventId()).isEqualTo(first.eventId());
        assertThat(retry.payload()).isEqualTo(first.payload());
        assertThat(retry.payloadSha256()).isEqualTo(first.payloadSha256());
    }

    @Test
    void acknowledgedSendThenLocalUpdateFailurePropagatesForTransactionRollbackAndReplay() {
        var pending = pending(0);
        when(repository.lock(EVENT)).thenReturn(Optional.of(pending));
        doNothing().when(transport).publish(pending);
        doThrow(new RuntimeException("synthetic status update failure")).when(repository).published(EVENT, NOW);

        assertThatThrownBy(() -> service().publish(EVENT)).isInstanceOf(RuntimeException.class);
        var order = inOrder(transport, repository);
        order.verify(transport).publish(pending);
        order.verify(repository).published(EVENT, NOW);
        verify(repository, never()).failed(any(), any(), any(), anyBoolean());
    }

    private ApplicationTelemetryOutboxAttemptService service() {
        return new ApplicationTelemetryOutboxAttemptService(
                repository, transport, properties, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static ApplicationTelemetryOutboxRepository.Pending pending(int attempts) {
        return new ApplicationTelemetryOutboxRepository.Pending(EVENT, RUN, ApplicationTelemetryProperties.TOPIC,
                "0123456789abcdef0123456789abcdef", "{\"event_id\":\"stable\",\"payload\":\"identical\"}",
                "a".repeat(64), attempts);
    }
}
