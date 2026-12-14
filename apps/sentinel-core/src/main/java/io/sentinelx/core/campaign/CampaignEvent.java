package io.sentinelx.core.campaign;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record CampaignEvent(
        @JsonProperty("event_id") UUID eventId,
        @JsonProperty("schema_name") String schemaName,
        @JsonProperty("schema_version") int schemaVersion,
        @JsonProperty("event_type") String eventType,
        @JsonProperty("event_action") CampaignAction eventAction,
        @JsonProperty("occurred_at") Instant occurredAt,
        @JsonProperty("published_at") Instant publishedAt,
        @JsonProperty("campaign_id") UUID campaignId,
        @JsonProperty("revision") long revision,
        @JsonProperty("tenant_id") UUID tenantId,
        @JsonProperty("attack_family") AttackFamily attackFamily,
        @JsonProperty("campaign_status") CampaignStatus campaignStatus,
        @JsonProperty("attack_stage") AttackStage attackStage,
        @JsonProperty("first_detection_at") Instant firstDetectionAt,
        @JsonProperty("last_detection_at") Instant lastDetectionAt,
        @JsonProperty("detection_count") int detectionCount,
        @JsonProperty("observed_patterns") List<AttackPattern> observedPatterns,
        @JsonProperty("max_unique_failed_accounts") int maxUniqueFailedAccounts,
        @JsonProperty("risk_score") int riskScore,
        @JsonProperty("severity") Severity severity,
        @JsonProperty("risk_factors") List<RiskFactor> riskFactors,
        @JsonProperty("response_targets") List<ResponseTarget> responseTargets,
        @JsonProperty("anchor_detection_id") UUID anchorDetectionId,
        @JsonProperty("latest_detection_id") UUID latestDetectionId,
        @JsonProperty("source_event_id") UUID sourceEventId,
        @JsonProperty("feature_snapshot_id") UUID featureSnapshotId,
        @JsonProperty("source_service") String sourceService,
        @JsonProperty("environment") String environment) {

    public static CampaignEvent from(CampaignMutation mutation, Instant publishedAt, String environment) {
        Campaign campaign = mutation.campaign();
        Instant occurredAt = mutation.action() == CampaignAction.CLOSED
                ? campaign.closedAt()
                : campaign.lastDetectionAt();
        return new CampaignEvent(
                DeterministicIds.campaignEventId(campaign.campaignId(), campaign.revision(), mutation.action()),
                "sentinel.security-campaign.event",
                2,
                "SECURITY_CAMPAIGN_SNAPSHOT",
                mutation.action(),
                occurredAt,
                publishedAt,
                campaign.campaignId(),
                campaign.revision(),
                campaign.tenantId(),
                campaign.attackFamily(),
                campaign.status(),
                campaign.attackStage(),
                campaign.firstDetectionAt(),
                campaign.lastDetectionAt(),
                campaign.detectionCount(),
                List.copyOf(campaign.observedPatterns()),
                campaign.maxUniqueFailedAccounts(),
                campaign.riskScore(),
                campaign.severity(),
                List.copyOf(campaign.riskFactors()),
                campaign.responseTargets().stream().map(ip -> new ResponseTarget("SOURCE_IP", ip)).toList(),
                campaign.anchorDetectionId(),
                campaign.latestDetectionId(),
                campaign.latestSourceEventId(),
                campaign.latestFeatureSnapshotId(),
                "sentinel-core",
                environment);
    }

    public record ResponseTarget(String type, String value) {}
}
