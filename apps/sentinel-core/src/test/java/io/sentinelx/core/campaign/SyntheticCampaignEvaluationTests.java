package io.sentinelx.core.campaign;

import static io.sentinelx.core.campaign.CampaignTestSupport.START;
import static io.sentinelx.core.campaign.CampaignTestSupport.detection;
import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import org.junit.jupiter.api.Test;

class SyntheticCampaignEvaluationTests {
    @Test
    void normalAndMistakeWithNoDetectionsProduceNoCampaigns() {
        assertThat(evaluate(0, 0, 0)).isNull();
    }

    @Test
    void twentyFiveConcentratedDetectionsProduceOneActiveCampaign() {
        Campaign campaign = evaluate(25, 0, 0);
        assertThat(campaign).isNotNull();
        assertThat(campaign.detectionCount()).isEqualTo(25);
        assertThat(campaign.status()).isEqualTo(CampaignStatus.ACTIVE);
        assertThat(campaign.attackStage()).isEqualTo(AttackStage.CREDENTIAL_ATTACK);
        assertThat(campaign.observedPatterns()).containsExactly(AttackPattern.CONCENTRATED);
    }

    @Test
    void distributedAndSuccessDetectionsProduceOneEscalatedCampaign() {
        Campaign campaign = evaluate(0, 27, 4);
        assertThat(campaign.detectionCount()).isEqualTo(31);
        assertThat(campaign.status()).isEqualTo(CampaignStatus.ESCALATED);
        assertThat(campaign.attackStage()).isEqualTo(AttackStage.POSSIBLE_ACCOUNT_COMPROMISE);
        assertThat(campaign.observedPatterns()).containsExactly(AttackPattern.DISTRIBUTED);
    }

    @Test
    void concentratedSuccessScenarioProducesOneEscalatedCampaignAndHigherRisk() {
        Campaign before = evaluate(12, 0, 0);
        Campaign campaign = before.accept(
                detection(13, DetectionVariant.SUCCESS_TRANSITION, START.plusSeconds(13), 12),
                START.plusSeconds(13));
        assertThat(campaign.detectionCount()).isEqualTo(13);
        assertThat(campaign.status()).isEqualTo(CampaignStatus.ESCALATED);
        assertThat(campaign.attackStage()).isEqualTo(AttackStage.POSSIBLE_ACCOUNT_COMPROMISE);
        assertThat(campaign.riskScore()).isGreaterThan(before.riskScore());
    }

    private static Campaign evaluate(int concentrated, int distributed, int transitions) {
        Campaign campaign = null;
        int sequence = 0;
        campaign = append(campaign, concentrated, DetectionVariant.CONCENTRATED, sequence);
        sequence += concentrated;
        campaign = append(campaign, distributed, DetectionVariant.DISTRIBUTED, sequence);
        sequence += distributed;
        return append(campaign, transitions, DetectionVariant.SUCCESS_TRANSITION, sequence);
    }

    private static Campaign append(Campaign campaign, int count, DetectionVariant variant, int offset) {
        Campaign current = campaign;
        for (int index = 0; index < count; index++) {
            int sequence = offset + index + 1;
            Instant occurredAt = START.plusSeconds(sequence);
            DetectionEvent event = detection(sequence, variant, occurredAt, variant == DetectionVariant.CONCENTRATED ? 8 : 20);
            current = current == null ? Campaign.create(event, occurredAt) : current.accept(event, occurredAt);
        }
        return current;
    }
}
