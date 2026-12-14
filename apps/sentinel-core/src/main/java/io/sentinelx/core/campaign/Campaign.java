package io.sentinelx.core.campaign;

import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

public record Campaign(
        UUID campaignId,
        UUID tenantId,
        AttackFamily attackFamily,
        CampaignStatus status,
        AttackStage attackStage,
        Instant firstDetectionAt,
        Instant lastDetectionAt,
        UUID anchorDetectionId,
        UUID latestDetectionId,
        UUID latestSourceEventId,
        UUID latestFeatureSnapshotId,
        int detectionCount,
        Set<AttackPattern> observedPatterns,
        int maxUniqueFailedAccounts,
        int riskScore,
        Severity severity,
        Set<RiskFactor> riskFactors,
        Set<String> responseTargets,
        long revision,
        Instant createdAt,
        Instant updatedAt,
        Instant closedAt) {

    public Campaign {
        observedPatterns = immutableEnumSet(observedPatterns);
        riskFactors = immutableEnumSet(riskFactors);
        responseTargets = Collections.unmodifiableSet(new TreeSet<>(responseTargets));
    }

    public static Campaign create(DetectionEvent detection, Instant processedAt) {
        var patterns = patternsFor(detection.variant());
        var stage = stageFor(detection.variant());
        var status = statusFor(stage);
        var risk = RiskModel.assess(patterns, stage, 1, detection.uniqueFailedAccounts(), 0);
        return new Campaign(
                DeterministicIds.campaignId(detection.tenantId(), detection.attackFamily(), detection.eventId()),
                detection.tenantId(),
                detection.attackFamily(),
                status,
                stage,
                detection.occurredAt(),
                detection.occurredAt(),
                detection.eventId(),
                detection.eventId(),
                detection.sourceEventId(),
                detection.featureSnapshotId(),
                1,
                patterns,
                detection.uniqueFailedAccounts(),
                risk.score(),
                risk.severity(),
                risk.factors(),
                detection.sourceIp() == null ? Set.of() : Set.of(detection.sourceIp()),
                1,
                processedAt,
                processedAt,
                null);
    }

    public Campaign accept(DetectionEvent detection, Instant processedAt) {
        if (status == CampaignStatus.CLOSED) {
            throw new IllegalStateException("closed campaigns cannot accept detections");
        }
        var patterns = observedPatterns.isEmpty()
                ? EnumSet.noneOf(AttackPattern.class)
                : EnumSet.copyOf(observedPatterns);
        patterns.addAll(patternsFor(detection.variant()));
        var stage = attackStage == AttackStage.POSSIBLE_ACCOUNT_COMPROMISE
                ? attackStage
                : stageFor(detection.variant());
        var newStatus = status == CampaignStatus.ESCALATED || stage == AttackStage.POSSIBLE_ACCOUNT_COMPROMISE
                ? CampaignStatus.ESCALATED
                : CampaignStatus.ACTIVE;
        int count = detectionCount + 1;
        int spread = Math.max(maxUniqueFailedAccounts, detection.uniqueFailedAccounts());
        var risk = RiskModel.assess(patterns, stage, count, spread, riskScore);
        var targets = new TreeSet<>(responseTargets);
        if (detection.sourceIp() != null) targets.add(detection.sourceIp());
        return new Campaign(
                campaignId,
                tenantId,
                attackFamily,
                newStatus,
                stage,
                detection.occurredAt().isBefore(firstDetectionAt) ? detection.occurredAt() : firstDetectionAt,
                detection.occurredAt().isAfter(lastDetectionAt) ? detection.occurredAt() : lastDetectionAt,
                anchorDetectionId,
                detection.eventId(),
                detection.sourceEventId(),
                detection.featureSnapshotId(),
                count,
                patterns,
                spread,
                risk.score(),
                risk.severity(),
                risk.factors(),
                targets,
                revision + 1,
                createdAt,
                processedAt,
                null);
    }

    public Campaign close(Instant evaluationTime) {
        if (status == CampaignStatus.CLOSED) return this;
        return new Campaign(
                campaignId, tenantId, attackFamily, CampaignStatus.CLOSED, attackStage,
                firstDetectionAt, lastDetectionAt, anchorDetectionId, latestDetectionId,
                latestSourceEventId, latestFeatureSnapshotId, detectionCount, observedPatterns,
                maxUniqueFailedAccounts, riskScore, severity, riskFactors, responseTargets,
                revision + 1,
                createdAt, evaluationTime, evaluationTime);
    }

    private static AttackStage stageFor(DetectionVariant variant) {
        return variant == DetectionVariant.SUCCESS_TRANSITION
                ? AttackStage.POSSIBLE_ACCOUNT_COMPROMISE
                : AttackStage.CREDENTIAL_ATTACK;
    }

    private static CampaignStatus statusFor(AttackStage stage) {
        return stage == AttackStage.POSSIBLE_ACCOUNT_COMPROMISE
                ? CampaignStatus.ESCALATED
                : CampaignStatus.ACTIVE;
    }

    private static Set<AttackPattern> patternsFor(DetectionVariant variant) {
        return switch (variant) {
            case CONCENTRATED -> EnumSet.of(AttackPattern.CONCENTRATED);
            case DISTRIBUTED -> EnumSet.of(AttackPattern.DISTRIBUTED);
            case SUCCESS_TRANSITION -> EnumSet.noneOf(AttackPattern.class);
        };
    }

    private static <E extends Enum<E>> Set<E> immutableEnumSet(Set<E> values) {
        return values.isEmpty()
                ? Collections.emptySet()
                : Collections.unmodifiableSet(EnumSet.copyOf(values));
    }
}
