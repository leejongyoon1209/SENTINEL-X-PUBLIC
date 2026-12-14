package io.sentinelx.core.campaign;

import java.time.Clock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnExpression("${sentinel.campaign.enabled:true} && ${sentinel.campaign.close-sweep-enabled:true}")
public class CampaignCloseScheduler {
    private static final Logger log = LoggerFactory.getLogger(CampaignCloseScheduler.class);
    private final CampaignService service;
    private final Clock clock;

    public CampaignCloseScheduler(CampaignService service, Clock clock) {
        this.service = service;
        this.clock = clock;
    }

    @Scheduled(fixedDelayString = "${sentinel.campaign.close-sweep-delay:PT30S}")
    public void closeInactiveCampaigns() {
        var evaluationTime = clock.instant();
        for (var campaignId : service.findClosableCampaigns(evaluationTime)) {
            try {
                service.close(campaignId, evaluationTime);
            } catch (RuntimeException exception) {
                log.error("Campaign close transaction failed campaignId={} failureType={}",
                        campaignId, exception.getClass().getSimpleName());
            }
        }
    }
}
