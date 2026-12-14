package io.sentinelx.core.campaign;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

public record RiskAssessment(int score, Severity severity, Set<RiskFactor> factors) {
    public RiskAssessment {
        factors = factors.isEmpty()
                ? Collections.emptySet()
                : Collections.unmodifiableSet(EnumSet.copyOf(factors));
    }
}
