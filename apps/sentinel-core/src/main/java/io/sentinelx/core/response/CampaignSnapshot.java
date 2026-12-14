package io.sentinelx.core.response;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record CampaignSnapshot(
        UUID eventId, UUID campaignId, long revision, UUID tenantId,
        String attackFamily, String campaignStatus, String attackStage,
        int riskScore, String severity, Instant occurredAt, List<String> sourceIps) {
    public CampaignSnapshot { sourceIps = List.copyOf(sourceIps); }
}
