package io.sentinelx.core.campaign;

import java.time.Instant;
import java.util.UUID;

public record CampaignOutboxEvent(
        UUID eventId,
        String aggregateType,
        UUID aggregateId,
        long campaignRevision,
        CampaignAction eventAction,
        String topic,
        String payload,
        CampaignOutboxStatus status,
        Instant createdAt,
        Instant publishedAt,
        int attemptCount,
        Instant lastAttemptAt) {}
