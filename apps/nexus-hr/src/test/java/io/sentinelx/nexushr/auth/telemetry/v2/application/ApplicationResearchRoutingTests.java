package io.sentinelx.nexushr.auth.telemetry.v2.application;

import static io.sentinelx.nexushr.auth.telemetry.v2.evidence.ResearchRoutingFixture.*;
import static org.mockito.Mockito.*;
import static org.assertj.core.api.Assertions.*;
import java.nio.file.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.ObjectMapper;

class ApplicationResearchRoutingTests {
    @TempDir Path temp;
    @Test void actualFactoryDurabilityLifecycleAndPublisherUseScopedRunOnly() throws Exception {
        var c=context();var evidence=evidence(temp.resolve("journal"),c);
        var repo=mock(ApplicationTelemetryOutboxRepository.class);
        var properties=new ApplicationTelemetryProperties(true,NORMAL,null,true,null,null,0,0);
        var factory=new ApplicationTelemetrySourceEventFactory(new ObjectMapper(),privacy());
        var service=new ApplicationTelemetryDurabilityService(properties,privacy(),factory,repo,CLOCK,evidence);
        var operation=UUID.randomUUID();service.recordStarted(c,operation,"READ_CURRENT_IDENTITY","IDENTITY_PROFILE",NOW);
        var event=service.persist(c,new ApplicationTelemetryObservation(operation,"READ_CURRENT_IDENTITY","IDENTITY_PROFILE","ALLOWED","COMPLETED",null,null,NOW));
        assertThat(event).isNotNull();service.recordTerminal(operation,NOW,event);
        verify(repo).recordStarted(RUN,operation,c.requestId(),"READ_CURRENT_IDENTITY","IDENTITY_PROFILE",NOW);
        verify(repo).recordTerminal(RUN,operation,NOW,event);
        verify(repo).insert(eq(event),eq(RUN),eq(c.requestId()),anyString(),eq(NOW));
        // Same source on an unenrolled ordinary context keeps the original run.
        service.persist(context(),new ApplicationTelemetryObservation(UUID.randomUUID(),"READ_CURRENT_IDENTITY","IDENTITY_PROFILE","ALLOWED","COMPLETED",null,null,NOW));
        verify(repo).insert(any(),eq(NORMAL),anyString(),anyString(),eq(NOW));
        var transport=mock(ApplicationTelemetryOutboxTransport.class);
        when(repo.lock(event)).thenReturn(Optional.of(new ApplicationTelemetryOutboxRepository.Pending(event,RUN,properties.topic(),c.requestId(),"SYNTHETIC","a".repeat(64),0)));
        var publisher=new ApplicationTelemetryOutboxAttemptService(repo,transport,properties,CLOCK,evidence);
        publisher.publish(event);verify(transport).publish(any());
        evidence.fence();
        assertThatThrownBy(()->publisher.publish(event)).hasMessage("B1_PUBLICATION_UNWITNESSED_OR_FENCED");
        verifyNoMoreInteractions(transport);
    }
}
