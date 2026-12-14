package io.sentinelx.core.campaign;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;
import org.springframework.kafka.support.Acknowledgment;

class DetectionKafkaListenerTests {
    private static final Instant NOW = Instant.parse("2026-08-10T00:00:00Z");
    private final DetectionEventParser parser = mock(DetectionEventParser.class);
    private final CampaignService service = mock(CampaignService.class);
    private final Acknowledgment acknowledgment = mock(Acknowledgment.class);
    private final DetectionKafkaListener listener = new DetectionKafkaListener(
            parser, service, Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void acknowledgesOnlyAfterCampaignAndOutboxTransactionReturns() {
        DetectionEvent detection = CampaignTestSupport.detection(
                1, DetectionVariant.CONCENTRATED, CampaignTestSupport.START, 8);
        when(parser.parse("payload")).thenReturn(detection);
        when(service.process(detection, NOW)).thenReturn(CampaignProcessResult.duplicateResult());

        listener.receive("payload", acknowledgment);

        verify(service).process(detection, NOW);
        verify(acknowledgment).acknowledge();
    }

    @Test
    void transactionFailureDoesNotAcknowledgeDetection() {
        DetectionEvent detection = CampaignTestSupport.detection(
                2, DetectionVariant.CONCENTRATED, CampaignTestSupport.START, 8);
        when(parser.parse("payload")).thenReturn(detection);
        when(service.process(detection, NOW)).thenThrow(new IllegalStateException("database unavailable"));

        assertThatThrownBy(() -> listener.receive("payload", acknowledgment))
                .isInstanceOf(IllegalStateException.class);

        verify(acknowledgment, never()).acknowledge();
    }

    @Test
    void rejectedInputIsAcknowledgedWithoutCallingCampaignService() {
        when(parser.parse("invalid")).thenThrow(new DetectionRejectedException("invalid"));

        listener.receive("invalid", acknowledgment);

        verify(service, never()).process(any(), any());
        verify(acknowledgment).acknowledge();
    }
}
