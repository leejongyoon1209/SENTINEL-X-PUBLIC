package io.sentinelx.core.campaign;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class CampaignOutboxAttemptServiceTests {
    private static final Instant ATTEMPTED_AT = Instant.parse("2026-08-10T00:00:00Z");
    private static final UUID EVENT_ID = UUID.fromString("0e0b0f2a-d237-5ff2-9f75-a82e2d73cadd");
    private final CampaignOutboxRepository repository = mock(CampaignOutboxRepository.class);
    private final CampaignOutboxTransport transport = mock(CampaignOutboxTransport.class);
    private final CampaignOutboxAttemptService service = new CampaignOutboxAttemptService(
            repository, transport, Clock.fixed(ATTEMPTED_AT, ZoneOffset.UTC));
    private CampaignOutboxEvent event;

    @BeforeEach
    void setUp() {
        event = new CampaignOutboxEvent(
                EVENT_ID,
                "SECURITY_CAMPAIGN",
                UUID.fromString("52d73618-9767-5278-89be-15900499c38f"),
                3,
                CampaignAction.ESCALATED,
                "sentinel.campaigns",
                "{\"event_id\":\"" + EVENT_ID + "\",\"revision\":3}",
                CampaignOutboxStatus.PENDING,
                ATTEMPTED_AT.minusSeconds(5),
                null,
                0,
                null);
        when(repository.findPendingByIdForUpdateSkipLocked(EVENT_ID)).thenReturn(Optional.of(event));
    }

    @Test
    void successfulAttemptPublishesImmutablePayloadAndMarksPublished() {
        service.publish(EVENT_ID);

        verify(transport).publish(event);
        verify(repository).markPublished(EVENT_ID, ATTEMPTED_AT);
        verify(repository, never()).markFailed(EVENT_ID, ATTEMPTED_AT);
    }

    @Test
    void failedTransportAttemptRemainsPendingAndRecordsAttemptMetadata() {
        doThrow(new CampaignPublicationException("unavailable", new IllegalStateException("test")))
                .when(transport).publish(event);

        service.publish(EVENT_ID);

        verify(repository).markFailed(EVENT_ID, ATTEMPTED_AT);
        verify(repository, never()).markPublished(EVENT_ID, ATTEMPTED_AT);
    }

    @Test
    void statusPersistenceFailureCausesSameDeterministicEventToBeRepublished() {
        doThrow(new IllegalStateException("simulated status update failure"))
                .doNothing()
                .when(repository).markPublished(EVENT_ID, ATTEMPTED_AT);

        assertThatThrownBy(() -> service.publish(EVENT_ID))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("status update failure");
        service.publish(EVENT_ID);

        verify(transport, org.mockito.Mockito.times(2)).publish(event);
        verify(repository, org.mockito.Mockito.times(2)).markPublished(EVENT_ID, ATTEMPTED_AT);
    }

    @Test
    void lockedOrAlreadyPublishedRowIsSkipped() {
        when(repository.findPendingByIdForUpdateSkipLocked(EVENT_ID)).thenReturn(Optional.empty());

        service.publish(EVENT_ID);

        verify(transport, never()).publish(event);
        verify(repository, never()).markPublished(EVENT_ID, ATTEMPTED_AT);
        verify(repository, never()).markFailed(EVENT_ID, ATTEMPTED_AT);
    }
}
