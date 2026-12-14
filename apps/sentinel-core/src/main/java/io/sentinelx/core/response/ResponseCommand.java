package io.sentinelx.core.response;

import com.fasterxml.jackson.annotation.JsonProperty;
import io.sentinelx.core.campaign.DeterministicIds;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record ResponseCommand(
        @JsonProperty("event_id") UUID eventId,
        @JsonProperty("schema_name") String schemaName,
        @JsonProperty("schema_version") int schemaVersion,
        @JsonProperty("event_type") String eventType,
        @JsonProperty("command_id") UUID commandId,
        @JsonProperty("issued_at") Instant issuedAt,
        @JsonProperty("campaign_id") UUID campaignId,
        @JsonProperty("campaign_revision") long campaignRevision,
        @JsonProperty("source_campaign_event_id") UUID sourceCampaignEventId,
        @JsonProperty("tenant_id") UUID tenantId,
        @JsonProperty("action") ResponseAction action,
        @JsonProperty("target_type") String targetType,
        @JsonProperty("target_value") String targetValue,
        @JsonProperty("scope") String scope,
        @JsonProperty("limit") int limit,
        @JsonProperty("window_seconds") int windowSeconds,
        @JsonProperty("ttl_seconds") int ttlSeconds,
        @JsonProperty("reason_codes") List<ResponseReason> reasonCodes) {
    private static final UUID NAMESPACE = UUID.fromString("90e44d40-b74b-5f7d-9069-0fc868706060");

    public static ResponseCommand from(ResponseDecision decision, String target, ResponseProperties properties) {
        String canonical = decision.campaignId() + ":" + decision.campaignRevision() + ":" + decision.action()
                + ":SOURCE_IP:" + target + ":AUTHENTICATION_LOGIN:response-command:v1";
        UUID id = DeterministicIds.uuid5(NAMESPACE, canonical);
        boolean strict = decision.action() == ResponseAction.STRICT_RATE_LIMIT;
        return new ResponseCommand(id, "sentinel.response-command.event", 1, "RESPONSE_COMMAND", id,
                decision.decidedAt(), decision.campaignId(), decision.campaignRevision(),
                decision.sourceCampaignEventId(), decision.tenantId(), decision.action(), "SOURCE_IP", target,
                "AUTHENTICATION_LOGIN",
                strict ? properties.strictMaxAttempts() : properties.temporaryMaxAttempts(),
                strict ? properties.strictWindowSeconds() : properties.temporaryWindowSeconds(),
                strict ? properties.strictTtlSeconds() : properties.temporaryTtlSeconds(),
                decision.reasons());
    }
}
