package io.sentinelx.core.console;

import static io.sentinelx.core.console.SecurityConsoleModels.*;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.transaction.annotation.Transactional;

@Service
@ConditionalOnProperty(name = "sentinel.console.enabled", matchIfMissing = true)
@Transactional(readOnly = true)
public class SecurityConsoleService {
    private static final int RECENT_DETECTION_LIMIT = 5;
    private final SecurityConsoleRepository repository;
    private final Clock clock;

    public SecurityConsoleService(SecurityConsoleRepository repository, Clock clock) {
        this.repository = repository;
        this.clock = clock;
    }

    public Overview overview(UUID tenantId) {
        return repository.overview(tenantId, clock.instant());
    }

    public PageResponse<CampaignSummary> campaigns(UUID tenantId, int page, int size) {
        long total = repository.campaignCount(tenantId);
        return PageResponse.of(repository.campaigns(tenantId, page, size, clock.instant()), page, size, total);
    }

    public CampaignDetail campaign(UUID tenantId, UUID campaignId) {
        CampaignView campaign = repository.campaign(tenantId, campaignId).orElseThrow(CampaignNotFoundException::new);
        DetectionSummary summary = repository.detectionSummary(tenantId, campaignId);
        List<DetectionView> recent = repository.detections(tenantId, campaignId, 0, RECENT_DETECTION_LIMIT);
        DecisionView decision = repository.latestDecision(tenantId, campaignId).orElse(null);
        List<CommandExecutionView> commands = repository.commands(tenantId, campaignId, clock.instant());
        return new CampaignDetail(campaign,
                new RiskExplanation(campaign.riskScore(), campaign.severity(), repository.riskFactors(tenantId, campaignId)),
                summary, recent, timeline(campaign, recent, decision, commands),
                new ResponseNarrative(decision, commands));
    }

    public PageResponse<DetectionView> detections(UUID tenantId, UUID campaignId, int page, int size) {
        repository.campaign(tenantId, campaignId).orElseThrow(CampaignNotFoundException::new);
        long total = repository.detectionCount(tenantId, campaignId);
        return PageResponse.of(repository.detections(tenantId, campaignId, page, size), page, size, total);
    }

    private static List<TimelineEvent> timeline(
            CampaignView campaign,
            List<DetectionView> detections,
            DecisionView decision,
            List<CommandExecutionView> commands) {
        var events = new ArrayList<TimelineEvent>();
        events.add(new TimelineEvent("CAMPAIGN_FIRST_OBSERVED", campaign.firstObservedAt(), campaign.campaignId()));
        detections.forEach(detection -> events.add(new TimelineEvent(
                "DETECTION", detection.occurredAt(), detection.detectionId())));
        if (!campaign.lastObservedAt().equals(campaign.firstObservedAt())) {
            events.add(new TimelineEvent("CAMPAIGN_LAST_OBSERVED", campaign.lastObservedAt(), campaign.campaignId()));
        }
        if (decision != null) {
            events.add(new TimelineEvent("RESPONSE_DECISION", decision.decidedAt(), decision.sourceCampaignEventId()));
        }
        for (CommandExecutionView command : commands) {
            events.add(new TimelineEvent("RESPONSE_COMMAND", command.issuedAt(), command.commandId()));
            if (command.executedAt() != null) {
                events.add(new TimelineEvent("RESPONSE_RESULT", command.executedAt(), command.commandId()));
            }
        }
        events.sort(Comparator.comparing(TimelineEvent::occurredAt)
                .thenComparingInt(event -> priority(event.type()))
                .thenComparing(event -> event.referenceId().toString()));
        return List.copyOf(events);
    }

    private static int priority(String type) {
        return switch (type) {
            case "CAMPAIGN_FIRST_OBSERVED" -> 0;
            case "DETECTION" -> 1;
            case "CAMPAIGN_LAST_OBSERVED" -> 2;
            case "RESPONSE_DECISION" -> 3;
            case "RESPONSE_COMMAND" -> 4;
            case "RESPONSE_RESULT" -> 5;
            default -> 99;
        };
    }
}
