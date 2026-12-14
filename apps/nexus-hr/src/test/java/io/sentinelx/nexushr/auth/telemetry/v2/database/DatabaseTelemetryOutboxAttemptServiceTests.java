package io.sentinelx.nexushr.auth.telemetry.v2.database;

import static org.assertj.core.api.Assertions.assertThatThrownBy;import static org.mockito.Mockito.*;
import java.time.Clock;import java.time.Duration;import java.time.Instant;import java.time.ZoneOffset;import java.util.Optional;import java.util.UUID;import org.junit.jupiter.api.Test;

class DatabaseTelemetryOutboxAttemptServiceTests{
    @Test void failedSendRetainsSameImmutableStoredEventForRetry(){var repository=mock(DatabaseTelemetryOutboxRepository.class);var transport=mock(DatabaseTelemetryOutboxTransport.class);UUID id=UUID.randomUUID();UUID run=UUID.randomUUID();var pending=new DatabaseTelemetryOutboxRepository.Pending(id,run,DatabaseTelemetryProperties.TOPIC,"key","{\"event_id\":\"fixed\"}","a".repeat(64),0);when(repository.lock(id)).thenReturn(Optional.of(pending));doThrow(new RuntimeException("synthetic")).when(transport).publish(pending);var properties=new DatabaseTelemetryProperties(true,run,null,false,Duration.ofSeconds(1),Duration.ofSeconds(5),3,10);var service=new DatabaseTelemetryOutboxAttemptService(repository,transport,properties,Clock.fixed(Instant.parse("2026-10-07T00:00:00Z"),ZoneOffset.UTC));service.publish(id);verify(repository).failed(eq(id),eq(Instant.parse("2026-10-07T00:00:00Z")),eq(Instant.parse("2026-10-07T00:00:05Z")),eq(false));verify(repository,never()).published(any(),any());}
}
