package io.sentinelx.core.campaign;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@ConditionalOnProperty(name = "sentinel.campaign.enabled", matchIfMissing = true)
public class CampaignService {
    private final CampaignRepository repository;
    private final CampaignProperties properties;
    private final CampaignOutboxWriter outboxWriter;

    public CampaignService(
            CampaignRepository repository,
            CampaignProperties properties,
            CampaignOutboxWriter outboxWriter) {
        this.repository = repository;
        this.properties = properties;
        this.outboxWriter = outboxWriter;
    }

    @Transactional
    public CampaignProcessResult process(DetectionEvent detection, Instant processedAt) {
        repository.lockScope(detection.tenantId(), detection.attackFamily());
        if (repository.detectionExists(detection.eventId())) {
            return CampaignProcessResult.duplicateResult();
        }

        Optional<Campaign> candidate = repository.findOpenByScopeForUpdate(
                        detection.tenantId(), detection.attackFamily())
                .stream()
                .filter(campaign -> CampaignCorrelationPolicy.isCompatible(
                        campaign, detection, properties.inactivityTimeout()))
                .findFirst();

        Campaign campaign;
        CampaignAction action;
        if (candidate.isEmpty()) {
            campaign = Campaign.create(detection, processedAt);
            repository.insertCampaign(campaign);
            action = CampaignAction.CREATED;
        } else {
            Campaign previous = candidate.orElseThrow();
            campaign = previous.accept(detection, processedAt);
            repository.updateCampaign(campaign);
            action = previous.status() == CampaignStatus.ACTIVE && campaign.status() == CampaignStatus.ESCALATED
                    ? CampaignAction.ESCALATED
                    : CampaignAction.UPDATED;
        }
        repository.insertDetection(detection, campaign.campaignId(), processedAt);
        outboxWriter.append(new CampaignMutation(campaign, action), processedAt);
        return CampaignProcessResult.accepted(campaign, action);
    }

    public List<UUID> findClosableCampaigns(Instant evaluationTime) {
        Duration timeout = properties.inactivityTimeout();
        return repository.findClosableIds(evaluationTime.minus(timeout));
    }

    @Transactional
    public Optional<CampaignMutation> close(UUID campaignId, Instant evaluationTime) {
        Optional<Campaign> locked = repository.findByIdForUpdate(campaignId);
        if (locked.isEmpty()) return Optional.empty();
        Campaign campaign = locked.orElseThrow();
        if (campaign.status() == CampaignStatus.CLOSED
                || evaluationTime.isBefore(campaign.lastDetectionAt().plus(properties.inactivityTimeout()))) {
            return Optional.empty();
        }
        Campaign closed = campaign.close(evaluationTime);
        repository.updateCampaign(closed);
        outboxWriter.append(new CampaignMutation(closed, CampaignAction.CLOSED), evaluationTime);
        return Optional.of(new CampaignMutation(closed, CampaignAction.CLOSED));
    }
}
