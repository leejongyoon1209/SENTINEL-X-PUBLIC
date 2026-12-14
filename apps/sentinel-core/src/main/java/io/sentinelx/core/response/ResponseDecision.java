package io.sentinelx.core.response;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record ResponseDecision(
        UUID sourceCampaignEventId, UUID campaignId, long campaignRevision, UUID tenantId,
        int riskScore, String severity, String attackStage, ResponseAction action,
        List<ResponseReason> reasons, List<String> targets, Instant decidedAt) {
    public ResponseDecision {
        reasons = List.copyOf(reasons);
        targets = List.copyOf(targets);
    }
}
