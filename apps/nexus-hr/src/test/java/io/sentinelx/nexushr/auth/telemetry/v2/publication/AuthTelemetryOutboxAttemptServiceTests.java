package io.sentinelx.nexushr.auth.telemetry.v2.publication;

import static org.mockito.Mockito.*;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class AuthTelemetryOutboxAttemptServiceTests {
    private static final Instant NOW=Instant.parse("2026-10-01T00:00:00Z");
    private static final UUID EVENT=UUID.fromString("10000000-0000-4000-8000-000000000001");
    private static final UUID RUN=UUID.fromString("90000000-0000-4000-8000-000000000001");
    private final AuthTelemetryOutboxRepository repository=mock(AuthTelemetryOutboxRepository.class);
    private final AuthTelemetryOutboxTransport transport=mock(AuthTelemetryOutboxTransport.class);
    private final AuthTelemetryPublicationProperties properties=new AuthTelemetryPublicationProperties(
            true,RUN,"sentinel.telemetry.v2.auth",true,Duration.ofSeconds(1),Duration.ofSeconds(5),3,10);

    @Test void acknowledgedSendMarksPublishedOnlyAfterTransportReturns() {
        var pending=pending(0); when(repository.lock(EVENT)).thenReturn(Optional.of(pending));
        new AuthTelemetryOutboxAttemptService(repository,transport,properties,Clock.fixed(NOW,ZoneOffset.UTC)).publish(EVENT);
        var order=inOrder(transport,repository); order.verify(transport).publish(pending); order.verify(repository).published(EVENT,NOW);
        verify(repository,never()).failed(any(),any(),any(),anyBoolean(),any());
    }

    @Test void sendFailureRetainsSameDurableEventForRetryAndEventuallyTerminates() {
        var pending=pending(1); when(repository.lock(EVENT)).thenReturn(Optional.of(pending));
        doThrow(new AuthTelemetryPublicationException(new RuntimeException("synthetic"))).when(transport).publish(pending);
        new AuthTelemetryOutboxAttemptService(repository,transport,properties,Clock.fixed(NOW,ZoneOffset.UTC)).publish(EVENT);
        verify(repository).failed(EVENT,NOW,NOW.plusSeconds(5),false,"KAFKA_SEND_FAILED");
        verify(repository,never()).published(any(),any());
    }

    @Test void kafkaAcceptedButStatusUpdateFailureRollsBackSoStoredEventIsRetried() {
        var pending=pending(0); when(repository.lock(EVENT)).thenReturn(Optional.of(pending));
        doThrow(new RuntimeException("synthetic status update failure")).when(repository).published(EVENT,NOW);
        assertThatThrownBy(()->new AuthTelemetryOutboxAttemptService(repository,transport,properties,
                Clock.fixed(NOW,ZoneOffset.UTC)).publish(EVENT)).isInstanceOf(RuntimeException.class);
        var order=inOrder(transport,repository);
        order.verify(transport).publish(pending);
        order.verify(repository).published(EVENT,NOW);
        verify(repository,never()).failed(any(),any(),any(),anyBoolean(),any());
    }

    private static AuthTelemetryOutboxRepository.Pending pending(int attempts){return new AuthTelemetryOutboxRepository.Pending(
            EVENT,RUN,"sentinel.telemetry.v2.auth","request-key","{\"event_id\":\"stable\"}","a".repeat(64),attempts);}
}
