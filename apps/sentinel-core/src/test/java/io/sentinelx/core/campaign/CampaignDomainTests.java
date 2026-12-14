package io.sentinelx.core.campaign;

import static io.sentinelx.core.campaign.CampaignTestSupport.START;
import static io.sentinelx.core.campaign.CampaignTestSupport.TENANT;
import static io.sentinelx.core.campaign.CampaignTestSupport.detection;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class CampaignDomainTests {
    @Test
    void deterministicIdsAreUuidV5AndChangeWithTheirCanonicalInputs() {
        var anchor = detection(1, DetectionVariant.CONCENTRATED, START, 8);
        UUID first = DeterministicIds.campaignId(TENANT, AttackFamily.CREDENTIAL_STUFFING, anchor.eventId());
        UUID replay = DeterministicIds.campaignId(TENANT, AttackFamily.CREDENTIAL_STUFFING, anchor.eventId());
        UUID other = DeterministicIds.campaignId(
                TENANT, AttackFamily.CREDENTIAL_STUFFING, detection(2, DetectionVariant.CONCENTRATED, START, 8).eventId());

        assertThat(first).isEqualTo(replay).isNotEqualTo(other);
        assertThat(first.version()).isEqualTo(5);
        assertThat(DeterministicIds.campaignEventId(first, 1, CampaignAction.CREATED).version()).isEqualTo(5);
        assertThat(DeterministicIds.campaignEventId(first, 1, CampaignAction.CREATED))
                .isNotEqualTo(DeterministicIds.campaignEventId(first, 2, CampaignAction.UPDATED));
    }

    @Test
    void patternsAreDistinctAndSuccessEscalatesStageStatusAndRiskMonotonically() {
        Campaign campaign = Campaign.create(detection(1, DetectionVariant.CONCENTRATED, START, 8), START);
        campaign = campaign.accept(detection(2, DetectionVariant.CONCENTRATED, START.plusSeconds(30), 8), START);
        campaign = campaign.accept(detection(3, DetectionVariant.DISTRIBUTED, START.plusSeconds(60), 20), START);
        int beforeTransition = campaign.riskScore();
        campaign = campaign.accept(detection(4, DetectionVariant.SUCCESS_TRANSITION, START.plusSeconds(90), 20), START);

        assertThat(campaign.observedPatterns()).containsExactly(AttackPattern.CONCENTRATED, AttackPattern.DISTRIBUTED);
        assertThat(campaign.attackStage()).isEqualTo(AttackStage.POSSIBLE_ACCOUNT_COMPROMISE);
        assertThat(campaign.status()).isEqualTo(CampaignStatus.ESCALATED);
        assertThat(campaign.riskScore()).isGreaterThan(beforeTransition);
        assertThat(campaign.riskFactors()).contains(
                RiskFactor.CREDENTIAL_STUFFING_BASE,
                RiskFactor.CONCENTRATED_PATTERN,
                RiskFactor.DISTRIBUTED_PATTERN,
                RiskFactor.POSSIBLE_ACCOUNT_COMPROMISE,
                RiskFactor.HIGH_ACCOUNT_SPREAD);

        int escalatedRisk = campaign.riskScore();
        Campaign late = campaign.accept(
                detection(5, DetectionVariant.CONCENTRATED, START.plusSeconds(15), 1), START.plusSeconds(120));
        assertThat(late.attackStage()).isEqualTo(AttackStage.POSSIBLE_ACCOUNT_COMPROMISE);
        assertThat(late.status()).isEqualTo(CampaignStatus.ESCALATED);
        assertThat(late.riskScore()).isGreaterThanOrEqualTo(escalatedRisk);
        assertThat(late.lastDetectionAt()).isEqualTo(START.plusSeconds(90));
    }

    @Test
    void sourceEvidenceIsDeduplicatedWithoutChangingCampaignIdentity() {
        DetectionEvent first = new DetectionEvent(UUID.randomUUID(), START, UUID.randomUUID(), UUID.randomUUID(),
                TENANT, DetectionVariant.CONCENTRATED, 8, "192.0.2.10");
        DetectionEvent replayedSource = new DetectionEvent(UUID.randomUUID(), START.plusSeconds(1), UUID.randomUUID(), UUID.randomUUID(),
                TENANT, DetectionVariant.DISTRIBUTED, 20, "192.0.2.10");
        DetectionEvent secondSource = new DetectionEvent(UUID.randomUUID(), START.plusSeconds(2), UUID.randomUUID(), UUID.randomUUID(),
                TENANT, DetectionVariant.DISTRIBUTED, 20, "192.0.2.11");
        Campaign campaign=Campaign.create(first,START).accept(replayedSource,START).accept(secondSource,START);
        assertThat(campaign.responseTargets()).containsExactly("192.0.2.10","192.0.2.11");
        assertThat(campaign.campaignId()).isEqualTo(DeterministicIds.campaignId(TENANT,AttackFamily.CREDENTIAL_STUFFING,first.eventId()));
    }

    @Test
    void closedCampaignCannotAcceptAnotherDetection() {
        Campaign campaign = Campaign.create(detection(1, DetectionVariant.CONCENTRATED, START, 8), START)
                .close(START.plus(Duration.ofMinutes(10)));
        assertThat(campaign.status()).isEqualTo(CampaignStatus.CLOSED);
        assertThatThrownBy(() -> campaign.accept(
                detection(2, DetectionVariant.CONCENTRATED, START.plusSeconds(1), 8), START))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void correlationUsesTenantFamilyAndTenMinuteEventTimeProximity() {
        Campaign campaign = Campaign.create(detection(1, DetectionVariant.CONCENTRATED, START, 8), START);
        assertThat(CampaignCorrelationPolicy.isCompatible(
                campaign, detection(2, DetectionVariant.DISTRIBUTED, START.plus(Duration.ofMinutes(10)), 20),
                Duration.ofMinutes(10))).isTrue();
        assertThat(CampaignCorrelationPolicy.isCompatible(
                campaign, detection(3, DetectionVariant.DISTRIBUTED,
                        START.plus(Duration.ofMinutes(10)).plusMillis(1), 20), Duration.ofMinutes(10))).isFalse();

        DetectionEvent otherTenant = new DetectionEvent(
                UUID.randomUUID(), START, UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(),
                DetectionVariant.DISTRIBUTED, 20);
        assertThat(CampaignCorrelationPolicy.isCompatible(campaign, otherTenant, Duration.ofMinutes(10))).isFalse();
    }

    @Test
    void riskBucketsAndCapAreExactAndSeverityBoundariesAreIndependent() {
        assertThat(RiskModel.assess(Set.of(), AttackStage.CREDENTIAL_ATTACK, 1, 9, 0).score()).isEqualTo(30);
        assertThat(RiskModel.assess(Set.of(), AttackStage.CREDENTIAL_ATTACK, 5, 10, 0).score()).isEqualTo(40);
        assertThat(RiskModel.assess(Set.of(), AttackStage.CREDENTIAL_ATTACK, 10, 20, 0).score()).isEqualTo(50);
        assertThat(RiskModel.assess(Set.of(), AttackStage.CREDENTIAL_ATTACK, 20, 50, 0).score()).isEqualTo(60);
        assertThat(RiskModel.assess(
                Set.of(AttackPattern.CONCENTRATED, AttackPattern.DISTRIBUTED),
                AttackStage.POSSIBLE_ACCOUNT_COMPROMISE, 20, 50, 0).score()).isEqualTo(95);
        assertThat(RiskModel.assess(Set.of(), AttackStage.CREDENTIAL_ATTACK, 1, 0, 75).score()).isEqualTo(75);

        assertThat(Severity.fromRisk(29)).isEqualTo(Severity.LOW);
        assertThat(Severity.fromRisk(30)).isEqualTo(Severity.MEDIUM);
        assertThat(Severity.fromRisk(49)).isEqualTo(Severity.MEDIUM);
        assertThat(Severity.fromRisk(50)).isEqualTo(Severity.HIGH);
        assertThat(Severity.fromRisk(74)).isEqualTo(Severity.HIGH);
        assertThat(Severity.fromRisk(75)).isEqualTo(Severity.CRITICAL);
    }
}
