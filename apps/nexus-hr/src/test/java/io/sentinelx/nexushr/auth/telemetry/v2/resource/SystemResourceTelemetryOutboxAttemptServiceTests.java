package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import static org.mockito.Mockito.*;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class SystemResourceTelemetryOutboxAttemptServiceTests {
    @Test void failedPublishRetriesStoredIdentityAndPayloadWithoutResampling() {
        var repository = mock(SystemResourceTelemetryOutboxRepository.class);
        var transport = mock(SystemResourceTelemetryOutboxTransport.class);
        UUID id = UUID.randomUUID(); UUID run = UUID.randomUUID();
        var pending = new SystemResourceTelemetryOutboxRepository.Pending(id, run,
                SystemResourceTelemetryProperties.TOPIC, "service:instance", "{\"event_id\":\"fixed\"}",
                "a".repeat(64), 0);
        var retry = new SystemResourceTelemetryOutboxRepository.Pending(id, run,
                pending.topic(), pending.key(), pending.payload(), pending.payloadSha256(), 1);
        when(repository.lock(id)).thenReturn(Optional.of(pending), Optional.of(retry));
        doThrow(new RuntimeException("synthetic")).doNothing().when(transport).publish(any());
        var properties = new SystemResourceTelemetryProperties(true, run, null, false,
                Duration.ofSeconds(10), "instance", null, Duration.ofSeconds(1), Duration.ofSeconds(5), 3, 10);
        var service = new SystemResourceTelemetryOutboxAttemptService(repository, transport, properties,
                Clock.fixed(Instant.parse("2026-10-08T00:00:00Z"), ZoneOffset.UTC));
        service.publish(id);
        verify(repository).failed(id, Instant.parse("2026-10-08T00:00:00Z"),
                Instant.parse("2026-10-08T00:00:05Z"), false);
        service.publish(id);
        verify(transport).publish(pending);
        verify(transport).publish(retry);
        verify(repository).published(id, Instant.parse("2026-10-08T00:00:00Z"));
    }
}
