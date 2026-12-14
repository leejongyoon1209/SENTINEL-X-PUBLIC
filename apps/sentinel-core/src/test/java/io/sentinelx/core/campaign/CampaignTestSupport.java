package io.sentinelx.core.campaign;

import java.time.Instant;
import java.util.UUID;

final class CampaignTestSupport {
    static final UUID TENANT = UUID.fromString("40000000-0000-0000-0000-000000000001");
    static final Instant START = Instant.parse("2026-08-09T06:00:00Z");

    private CampaignTestSupport() {}

    static DetectionEvent detection(int sequence, DetectionVariant variant, Instant occurredAt, int spread) {
        return new DetectionEvent(
                UUID.nameUUIDFromBytes(("detection-" + sequence).getBytes()),
                occurredAt,
                UUID.nameUUIDFromBytes(("feature-" + sequence).getBytes()),
                UUID.nameUUIDFromBytes(("source-" + sequence).getBytes()),
                TENANT,
                variant,
                spread);
    }
}
