package io.sentinelx.nexushr.auth.telemetry.v2.database;

import static io.sentinelx.nexushr.auth.telemetry.v2.evidence.ResearchRoutingFixture.*;
import static org.mockito.Mockito.*;
import static org.assertj.core.api.Assertions.*;
import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.ObjectMapper;

class DatabaseResearchRoutingTests {
    @TempDir Path temp;
    @Test void originalDatabaseIdentityRoutesToResearchAndForeignContextStaysNormal() throws Exception {
        var c=context();var evidence=evidence(temp.resolve("journal"),c);
        var repo=mock(DatabaseTelemetryOutboxRepository.class);
        var properties=new DatabaseTelemetryProperties(true,NORMAL,null,true,null,null,0,0);
        var factory=new DatabaseTelemetrySourceEventFactory(new ObjectMapper(),privacy());
        var service=new DatabaseTelemetryDurabilityService(properties,privacy(),factory,repo,CLOCK,evidence);
        var event=new DatabaseTelemetryObservation(UUID.randomUUID(),UUID.randomUUID(),new SqlNormalizer().normalize("select 1"),"SUCCESS",null,1L,null,null,NOW);
        service.persist(c,event);verify(repo).insert(eq(event.eventId()),eq(RUN),eq(c.requestId()),anyString(),eq(NOW));
        service.persist(null,event);verify(repo).insert(eq(event.eventId()),eq(NORMAL),eq(event.eventId().toString()),anyString(),eq(NOW));
        var transport=mock(DatabaseTelemetryOutboxTransport.class);
        when(repo.lock(event.eventId())).thenReturn(Optional.of(new DatabaseTelemetryOutboxRepository.Pending(event.eventId(),RUN,properties.topic(),c.requestId(),"SYNTHETIC","a".repeat(64),0)));
        var publisher=new DatabaseTelemetryOutboxAttemptService(repo,transport,properties,CLOCK,evidence);
        publisher.publish(event.eventId());verify(transport).publish(any());evidence.fence();
        assertThatThrownBy(()->publisher.publish(event.eventId())).hasMessage("B1_PUBLICATION_UNWITNESSED_OR_FENCED");
        verifyNoMoreInteractions(transport);
    }
}
