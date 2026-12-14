package io.sentinelx.core.campaign;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record DetectionEvent(
        UUID eventId,
        Instant occurredAt,
        UUID featureSnapshotId,
        UUID sourceEventId,
        UUID tenantId,
        DetectionVariant variant,
        int uniqueFailedAccounts,
        String sourceIp,
        List<String> matchedRules,
        List<String> reasonCodes,
        String evidenceJson) {
    public DetectionEvent {
        if (eventId == null || occurredAt == null || featureSnapshotId == null || sourceEventId == null
                || tenantId == null || variant == null) {
            throw new IllegalArgumentException("detection event fields are required");
        }
        if (uniqueFailedAccounts < 0) {
            throw new IllegalArgumentException("unique failed accounts must be non-negative");
        }
        matchedRules = matchedRules == null ? List.of() : List.copyOf(matchedRules);
        reasonCodes = reasonCodes == null ? List.of() : List.copyOf(reasonCodes);
    }

    public DetectionEvent(
            UUID eventId, Instant occurredAt, UUID featureSnapshotId, UUID sourceEventId,
            UUID tenantId, DetectionVariant variant, int uniqueFailedAccounts) {
        this(eventId, occurredAt, featureSnapshotId, sourceEventId, tenantId, variant,
                uniqueFailedAccounts, null, List.of(), List.of(), null);
    }

    public DetectionEvent(
            UUID eventId, Instant occurredAt, UUID featureSnapshotId, UUID sourceEventId,
            UUID tenantId, DetectionVariant variant, int uniqueFailedAccounts, String sourceIp) {
        this(eventId, occurredAt, featureSnapshotId, sourceEventId, tenantId, variant,
                uniqueFailedAccounts, sourceIp, List.of(), List.of(), null);
    }

    public AttackFamily attackFamily() {
        return AttackFamily.CREDENTIAL_STUFFING;
    }
}
