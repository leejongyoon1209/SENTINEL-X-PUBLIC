package io.sentinelx.core.console;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import tools.jackson.databind.JsonNode;

public final class SecurityConsoleModels {
    private SecurityConsoleModels() {}

    public record Overview(long activeCampaigns, long criticalCampaigns, long activeResponses) {}

    public record PageMetadata(int number, int size, long totalElements, int totalPages) {}

    public record PageResponse<T>(List<T> items, PageMetadata page) {
        public PageResponse {
            items = List.copyOf(items);
        }

        public static <T> PageResponse<T> of(List<T> items, int number, int size, long total) {
            int pages = total == 0 ? 0 : (int) Math.ceil((double) total / size);
            return new PageResponse<>(items, new PageMetadata(number, size, total, pages));
        }
    }

    public record ResponseSummary(
            String decision,
            List<String> reasonCodes,
            String executionStatus,
            String enforcementStatus) {
        public ResponseSummary {
            reasonCodes = reasonCodes == null ? List.of() : List.copyOf(reasonCodes);
        }
    }

    public record CampaignSummary(
            UUID campaignId,
            String attackFamily,
            String lifecycleStatus,
            String attackStage,
            int riskScore,
            String severity,
            Instant firstObservedAt,
            Instant lastObservedAt,
            int detectionCount,
            ResponseSummary response) {}

    public record CampaignView(
            UUID campaignId,
            String attackFamily,
            String lifecycleStatus,
            String attackStage,
            int riskScore,
            String severity,
            Instant firstObservedAt,
            Instant lastObservedAt,
            int detectionCount,
            long revision) {}

    public record RiskExplanation(int score, String severity, List<String> factors) {
        public RiskExplanation {
            factors = List.copyOf(factors);
        }
    }

    public record DetectionSummary(long total, Map<String, Long> primaryPatterns) {
        public DetectionSummary {
            primaryPatterns = Map.copyOf(primaryPatterns);
        }
    }

    public record DetectionView(
            UUID detectionId,
            Instant occurredAt,
            String primaryPattern,
            List<String> matchedRules,
            List<String> reasonCodes,
            String sourceIp,
            boolean explanationAvailable,
            JsonNode evidence) {
        public DetectionView {
            matchedRules = List.copyOf(matchedRules);
            reasonCodes = List.copyOf(reasonCodes);
        }
    }

    public record DecisionView(
            UUID sourceCampaignEventId,
            long campaignRevision,
            String action,
            List<String> reasonCodes,
            int targetCount,
            Instant decidedAt) {
        public DecisionView {
            reasonCodes = List.copyOf(reasonCodes);
        }
    }

    public record CommandExecutionView(
            UUID commandId,
            long campaignRevision,
            String action,
            String targetType,
            String target,
            String scope,
            int limit,
            int windowSeconds,
            int ttlSeconds,
            Instant issuedAt,
            String executionResult,
            String effectiveAction,
            Instant executedAt,
            Instant expiresAt,
            String resultReason,
            String enforcementStatus) {}

    public record ResponseNarrative(DecisionView decision, List<CommandExecutionView> commands) {
        public ResponseNarrative {
            commands = List.copyOf(commands);
        }
    }

    public record TimelineEvent(String type, Instant occurredAt, UUID referenceId) {}

    public record CampaignDetail(
            CampaignView campaign,
            RiskExplanation riskExplanation,
            DetectionSummary detectionSummary,
            List<DetectionView> recentDetections,
            List<TimelineEvent> timeline,
            ResponseNarrative response) {
        public CampaignDetail {
            recentDetections = List.copyOf(recentDetections);
            timeline = List.copyOf(timeline);
        }
    }
}
