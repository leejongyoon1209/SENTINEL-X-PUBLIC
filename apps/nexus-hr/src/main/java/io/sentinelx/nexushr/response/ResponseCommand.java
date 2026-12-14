package io.sentinelx.nexushr.response;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record ResponseCommand(
        UUID eventId, UUID commandId, Instant issuedAt, UUID campaignId, long campaignRevision,
        UUID tenantId, String action, String targetValue, int limit, int windowSeconds, int ttlSeconds,
        List<String> reasonCodes) {}
