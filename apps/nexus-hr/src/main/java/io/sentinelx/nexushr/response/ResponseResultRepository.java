package io.sentinelx.nexushr.response;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class ResponseResultRepository {
    private final NamedParameterJdbcTemplate jdbc;

    public ResponseResultRepository(NamedParameterJdbcTemplate jdbc) { this.jdbc = jdbc; }

    public void insertResultAndOutbox(ResponseCommand command, EnforcementResult result, String topic, String payload) {
        var parameters = new MapSqlParameterSource()
                .addValue("eventId", command.commandId()).addValue("commandId", command.commandId())
                .addValue("campaignId", command.campaignId()).addValue("revision", command.campaignRevision())
                .addValue("tenantId", command.tenantId()).addValue("action", command.action())
                .addValue("target", command.targetValue()).addValue("result", result.result())
                .addValue("effectiveAction", result.effectiveAction())
                .addValue("executedAt", Timestamp.from(result.executedAt()))
                .addValue("expiresAt", result.expiresAt() == null ? null : Timestamp.from(result.expiresAt()))
                .addValue("reason", result.reasonCode()).addValue("payload", payload)
                .addValue("createdAt", Timestamp.from(Instant.now())).addValue("topic", topic);
        jdbc.update("""
                INSERT INTO response_execution_result(event_id,command_id,campaign_id,campaign_revision,tenant_id,
                    action,target_type,target_value,scope,result,effective_action,executed_at,expires_at,reason_code,payload,created_at)
                VALUES (:eventId,:commandId,:campaignId,:revision,:tenantId,:action,'SOURCE_IP',:target,
                    'AUTHENTICATION_LOGIN',:result,:effectiveAction,:executedAt,:expiresAt,:reason,CAST(:payload AS JSONB),:createdAt)
                ON CONFLICT (event_id) DO NOTHING
                """, parameters);
        assertPayloadStable("response_execution_result", command.commandId(), payload);
        jdbc.update("""
                INSERT INTO response_result_outbox(event_id,aggregate_type,aggregate_id,topic,payload,status,created_at)
                VALUES (:eventId,'RESPONSE_COMMAND',:commandId,:topic,CAST(:payload AS JSONB),'PENDING',:createdAt)
                ON CONFLICT (event_id) DO NOTHING
                """, parameters);
        assertPayloadStable("response_result_outbox", command.commandId(), payload);
    }

    private void assertPayloadStable(String table, UUID eventId, String payload) {
        Integer matches = jdbc.queryForObject("SELECT count(*) FROM " + table
                        + " WHERE event_id=:id AND payload=CAST(:payload AS JSONB)",
                new MapSqlParameterSource("id", eventId).addValue("payload", payload), Integer.class);
        if (matches == null || matches != 1) {
            throw new IllegalStateException("conflicting response result payload for eventId=" + eventId);
        }
    }

    public List<UUID> findPendingIds(int limit) {
        return jdbc.query("""
                SELECT event_id FROM response_result_outbox
                WHERE status='PENDING' ORDER BY created_at,event_id LIMIT :limit
                """, new MapSqlParameterSource("limit", limit), (rs,row)->rs.getObject(1,UUID.class));
    }

    public Optional<PendingResult> lockPending(UUID eventId) {
        return jdbc.query("""
                SELECT event_id,aggregate_id,topic,payload::text AS payload,attempt_count
                FROM response_result_outbox WHERE event_id=:id AND status='PENDING'
                FOR UPDATE SKIP LOCKED
                """, new MapSqlParameterSource("id",eventId), (rs,row)->new PendingResult(
                rs.getObject("event_id",UUID.class),rs.getObject("aggregate_id",UUID.class),
                rs.getString("topic"),rs.getString("payload"),rs.getInt("attempt_count")))
                .stream().findFirst();
    }

    public void markPublished(UUID eventId, Instant at) {
        jdbc.update("""
                UPDATE response_result_outbox SET status='PUBLISHED',attempt_count=attempt_count+1,
                    last_attempt_at=:at,published_at=:at WHERE event_id=:id AND status='PENDING'
                """,new MapSqlParameterSource("id",eventId).addValue("at",Timestamp.from(at)));
    }

    public void markFailed(UUID eventId, Instant at) {
        jdbc.update("""
                UPDATE response_result_outbox SET attempt_count=attempt_count+1,last_attempt_at=:at
                WHERE event_id=:id AND status='PENDING'
                """,new MapSqlParameterSource("id",eventId).addValue("at",Timestamp.from(at)));
    }

    public record PendingResult(UUID eventId, UUID commandId, String topic, String payload, int attemptCount) {}
}
