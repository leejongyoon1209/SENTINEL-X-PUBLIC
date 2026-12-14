package io.sentinelx.core.campaign;

import java.time.Duration;

public final class CampaignCorrelationPolicy {
    private CampaignCorrelationPolicy() {}

    public static boolean isCompatible(Campaign campaign, DetectionEvent detection, Duration inactivityTimeout) {
        if (campaign.status() == CampaignStatus.CLOSED
                || !campaign.tenantId().equals(detection.tenantId())
                || campaign.attackFamily() != detection.attackFamily()) {
            return false;
        }
        if (!detection.occurredAt().isBefore(campaign.lastDetectionAt())) {
            return !detection.occurredAt().isAfter(campaign.lastDetectionAt().plus(inactivityTimeout));
        }
        return !detection.occurredAt().isBefore(campaign.firstDetectionAt().minus(inactivityTimeout));
    }
}
