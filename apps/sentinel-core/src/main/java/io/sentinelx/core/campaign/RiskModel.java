package io.sentinelx.core.campaign;

import java.util.EnumSet;
import java.util.Set;

public final class RiskModel {
    private RiskModel() {}

    public static RiskAssessment assess(
            Set<AttackPattern> patterns,
            AttackStage stage,
            int detectionCount,
            int maxUniqueFailedAccounts,
            int previousRisk) {
        int raw = 30;
        var factors = EnumSet.of(RiskFactor.CREDENTIAL_STUFFING_BASE);
        if (patterns.contains(AttackPattern.CONCENTRATED)) {
            raw += 5;
            factors.add(RiskFactor.CONCENTRATED_PATTERN);
        }
        if (patterns.contains(AttackPattern.DISTRIBUTED)) {
            raw += 10;
            factors.add(RiskFactor.DISTRIBUTED_PATTERN);
        }
        if (stage == AttackStage.POSSIBLE_ACCOUNT_COMPROMISE) {
            raw += 30;
            factors.add(RiskFactor.POSSIBLE_ACCOUNT_COMPROMISE);
        }
        if (detectionCount >= 20) {
            raw += 15;
            factors.add(RiskFactor.SUSTAINED_ACTIVITY);
        } else if (detectionCount >= 10) {
            raw += 10;
            factors.add(RiskFactor.SUSTAINED_ACTIVITY);
        } else if (detectionCount >= 5) {
            raw += 5;
            factors.add(RiskFactor.SUSTAINED_ACTIVITY);
        }
        if (maxUniqueFailedAccounts >= 50) {
            raw += 15;
            factors.add(RiskFactor.HIGH_ACCOUNT_SPREAD);
        } else if (maxUniqueFailedAccounts >= 20) {
            raw += 10;
            factors.add(RiskFactor.HIGH_ACCOUNT_SPREAD);
        } else if (maxUniqueFailedAccounts >= 10) {
            raw += 5;
            factors.add(RiskFactor.HIGH_ACCOUNT_SPREAD);
        }
        int score = Math.max(previousRisk, Math.min(95, raw));
        return new RiskAssessment(score, Severity.fromRisk(score), factors);
    }
}
