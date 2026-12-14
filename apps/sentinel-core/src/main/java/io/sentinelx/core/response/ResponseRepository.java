package io.sentinelx.core.response;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
@ConditionalOnProperty(name="sentinel.response.policy-enabled", matchIfMissing=true)
public class ResponseRepository {
    private final NamedParameterJdbcTemplate jdbc;
    public ResponseRepository(NamedParameterJdbcTemplate jdbc) { this.jdbc = jdbc; }

    public boolean decisionExists(UUID sourceEventId) {
        return Boolean.TRUE.equals(jdbc.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM response_decision WHERE source_campaign_event_id=:id)",
                new MapSqlParameterSource("id", sourceEventId), Boolean.class));
    }

    public void insertDecision(ResponseDecision decision) {
        jdbc.update("""
                INSERT INTO response_decision (
                    source_campaign_event_id, campaign_id, campaign_revision, tenant_id, risk_score,
                    severity, attack_stage, decision_action, reason_codes, target_count, decided_at
                ) VALUES (:sourceId,:campaignId,:revision,:tenantId,:risk,:severity,:stage,:action,:reasons,:count,:decidedAt)
                """, new MapSqlParameterSource()
                .addValue("sourceId", decision.sourceCampaignEventId()).addValue("campaignId", decision.campaignId())
                .addValue("revision", decision.campaignRevision()).addValue("tenantId", decision.tenantId())
                .addValue("risk", decision.riskScore()).addValue("severity", decision.severity())
                .addValue("stage", decision.attackStage()).addValue("action", decision.action().name())
                .addValue("reasons", join(decision.reasons())).addValue("count", decision.targets().size())
                .addValue("decidedAt", Timestamp.from(decision.decidedAt())));
    }

    public void insertCommand(ResponseCommand command, String payload, String topic) {
        var params = new MapSqlParameterSource()
                .addValue("id", command.commandId()).addValue("campaignId", command.campaignId())
                .addValue("revision", command.campaignRevision()).addValue("sourceId", command.sourceCampaignEventId())
                .addValue("tenantId", command.tenantId()).addValue("action", command.action().name())
                .addValue("target", command.targetValue()).addValue("issuedAt", Timestamp.from(command.issuedAt()))
                .addValue("expiresAt", Timestamp.from(command.issuedAt().plusSeconds(command.ttlSeconds())))
                .addValue("topic", topic).addValue("payload", payload);
        jdbc.update("""
                INSERT INTO response_command (command_id,campaign_id,campaign_revision,source_campaign_event_id,
                    tenant_id,action,target_type,target_value,scope,issued_at,expires_at)
                VALUES (:id,:campaignId,:revision,:sourceId,:tenantId,:action,'SOURCE_IP',:target,
                    'AUTHENTICATION_LOGIN',:issuedAt,:expiresAt)
                """, params);
        jdbc.update("""
                INSERT INTO response_command_outbox (event_id,command_id,topic,payload,status,created_at,attempt_count)
                VALUES (:id,:id,:topic,CAST(:payload AS JSONB),'PENDING',:issuedAt,0)
                """, params);
    }

    public List<UUID> findPendingIds(int limit) {
        return jdbc.query("SELECT event_id FROM response_command_outbox WHERE status='PENDING' ORDER BY created_at,event_id LIMIT :limit",
                new MapSqlParameterSource("limit", limit), (rs, row) -> rs.getObject(1, UUID.class));
    }

    public Optional<PendingCommand> lockPending(UUID id) {
        return jdbc.query("""
                SELECT event_id,command_id,topic,payload::text AS payload,attempt_count
                FROM response_command_outbox WHERE event_id=:id AND status='PENDING' FOR UPDATE SKIP LOCKED
                """, new MapSqlParameterSource("id", id), (rs, row) -> new PendingCommand(
                rs.getObject("event_id", UUID.class), rs.getObject("command_id", UUID.class),
                rs.getString("topic"), rs.getString("payload"), rs.getInt("attempt_count"))).stream().findFirst();
    }

    public void markPublished(UUID id, Instant at) {
        updateAttempt(id, at, "PUBLISHED");
    }
    public void markFailed(UUID id, Instant at) { updateAttempt(id, at, "PENDING"); }
    private void updateAttempt(UUID id, Instant at, String status) {
        jdbc.update("""
                UPDATE response_command_outbox SET status=:status,attempt_count=attempt_count+1,
                    last_attempt_at=:at,published_at=CASE WHEN :status='PUBLISHED' THEN :at ELSE published_at END
                WHERE event_id=:id AND status='PENDING'
                """, new MapSqlParameterSource("id", id).addValue("at", Timestamp.from(at)).addValue("status", status));
    }

    public void insertResult(String payload, UUID eventId, UUID commandId, String result, String action,
            Instant executedAt, Instant expiresAt, String reason) {
        int inserted=jdbc.update("""
                INSERT INTO response_result(event_id,command_id,result,effective_action,executed_at,expires_at,reason_code,payload)
                VALUES (:eventId,:commandId,:result,:action,:executedAt,:expiresAt,:reason,CAST(:payload AS JSONB))
                ON CONFLICT (event_id) DO NOTHING
                """, new MapSqlParameterSource("eventId", eventId).addValue("commandId", commandId)
                .addValue("result", result).addValue("action", action).addValue("executedAt", Timestamp.from(executedAt))
                .addValue("expiresAt", expiresAt == null ? null : Timestamp.from(expiresAt)).addValue("reason", reason)
                .addValue("payload", payload));
        if(inserted==0){
            Integer matching=jdbc.queryForObject("""
                    SELECT count(*) FROM response_result
                    WHERE event_id=:eventId AND payload=CAST(:payload AS JSONB)
                    """,new MapSqlParameterSource("eventId",eventId).addValue("payload",payload),Integer.class);
            if(matching==null||matching!=1)throw new IllegalStateException("conflicting response result eventId="+eventId);
        }
    }

    private static String join(List<? extends Enum<?>> values) {
        return values.stream().map(Enum::name).collect(Collectors.joining(","));
    }
    public record PendingCommand(UUID eventId, UUID commandId, String topic, String payload, int attempts) {}
}
