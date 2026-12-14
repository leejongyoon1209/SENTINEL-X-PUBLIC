package io.sentinelx.nexushr.response;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;
import java.util.UUID;

public record ResponseResultEvent(
        @JsonProperty("event_id") UUID eventId,@JsonProperty("schema_name") String schemaName,
        @JsonProperty("schema_version") int schemaVersion,@JsonProperty("event_type") String eventType,
        @JsonProperty("command_id") UUID commandId,@JsonProperty("campaign_id") UUID campaignId,
        @JsonProperty("campaign_revision") long campaignRevision,@JsonProperty("tenant_id") UUID tenantId,
        @JsonProperty("action") String action,@JsonProperty("target_type") String targetType,
        @JsonProperty("target_value") String targetValue,@JsonProperty("scope") String scope,
        @JsonProperty("result") String result,@JsonProperty("effective_action") String effectiveAction,
        @JsonProperty("executed_at") Instant executedAt,@JsonProperty("expires_at") Instant expiresAt,
        @JsonProperty("reason_code") String reasonCode) {
    public static ResponseResultEvent from(ResponseCommand command,EnforcementResult result){
        return new ResponseResultEvent(command.commandId(),"sentinel.response-result.event",1,"RESPONSE_RESULT",
                command.commandId(),command.campaignId(),command.campaignRevision(),command.tenantId(),command.action(),
                "SOURCE_IP",command.targetValue(),"AUTHENTICATION_LOGIN",result.result(),result.effectiveAction(),
                result.executedAt(),result.expiresAt(),result.reasonCode());
    }
}
