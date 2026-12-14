package io.sentinelx.core.campaign;

import java.util.Optional;

public record CampaignProcessResult(boolean duplicate, Optional<CampaignMutation> mutation) {
    public static CampaignProcessResult duplicateResult() {
        return new CampaignProcessResult(true, Optional.empty());
    }

    public static CampaignProcessResult accepted(Campaign campaign, CampaignAction action) {
        return new CampaignProcessResult(false, Optional.of(new CampaignMutation(campaign, action)));
    }
}
