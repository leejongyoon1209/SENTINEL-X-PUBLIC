package io.sentinelx.nexushr.auth.telemetry.v2.r2;

import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;
import org.springframework.boot.context.properties.ConfigurationProperties;

/** Required labels/pin only. Configuration is not policy approval or boot attestation. */
@ConfigurationProperties("sentinel.research.r2.local-asof")
public record R2LocalAsofProperties(boolean enabled, Path producerFactsRoot, String approvedPolicySha256,
        UUID bootId, String writerId, String clockId, String scheduleId, int rowLimit, Instant pilotStart) {
    public R2LocalAsofProperties {
        if (enabled && (producerFactsRoot == null || !producerFactsRoot.isAbsolute()
                || !producerFactsRoot.normalize().equals(producerFactsRoot)
                || producerFactsRoot.toString().startsWith("\\\\")
                || producerFactsRoot.toString().startsWith("//")
                || approvedPolicySha256 == null || !approvedPolicySha256.matches("[0-9a-f]{64}") || bootId == null
                || writerId == null || writerId.isBlank() || clockId == null || clockId.isBlank()
                || scheduleId == null || !scheduleId.matches("[A-Za-z0-9._-]{1,64}")
                || rowLimit < 1 || rowLimit > 4096 || pilotStart==null
                || !pilotStart.equals(pilotStart.truncatedTo(java.time.temporal.ChronoUnit.MINUTES))))
            throw new IllegalArgumentException("R2_LOCAL_CONFIGURATION_REQUIRED");
    }
}
