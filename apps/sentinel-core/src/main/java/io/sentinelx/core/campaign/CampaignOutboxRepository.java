package io.sentinelx.core.campaign;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
@ConditionalOnProperty(name = "sentinel.campaign.enabled", matchIfMissing = true)
public class CampaignOutboxRepository {
    private final NamedParameterJdbcTemplate jdbc;

    public CampaignOutboxRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public void insert(CampaignEvent event, String topic, String payload, Instant createdAt) {
        int rows = jdbc.update("""
                INSERT INTO campaign_outbox (
                    event_id, aggregate_type, aggregate_id, campaign_revision,
                    event_action, topic, payload, status, created_at,
                    published_at, attempt_count, last_attempt_at
                ) VALUES (
                    :eventId, 'SECURITY_CAMPAIGN', :aggregateId, :revision,
                    :action, :topic, CAST(:payload AS JSONB), 'PENDING', :createdAt,
                    NULL, 0, NULL
                )
                """, new MapSqlParameterSource()
                .addValue("eventId", event.eventId())
                .addValue("aggregateId", event.campaignId())
                .addValue("revision", event.revision())
                .addValue("action", event.eventAction().name())
                .addValue("topic", topic)
                .addValue("payload", payload)
                .addValue("createdAt", Timestamp.from(createdAt)));
        requireOneRow(rows, "insert campaign outbox event");
    }

    public List<UUID> findPublishableIds(int batchSize) {
        return jdbc.query("""
                SELECT candidate.event_id
                FROM campaign_outbox candidate
                WHERE candidate.status = 'PENDING'
                  AND NOT EXISTS (
                    SELECT 1 FROM campaign_outbox earlier
                    WHERE earlier.aggregate_id = candidate.aggregate_id
                      AND earlier.status = 'PENDING'
                      AND earlier.campaign_revision < candidate.campaign_revision
                  )
                ORDER BY candidate.created_at, candidate.aggregate_id,
                         candidate.campaign_revision, candidate.event_id
                LIMIT :batchSize
                """, new MapSqlParameterSource("batchSize", batchSize),
                (result, row) -> result.getObject("event_id", UUID.class));
    }

    public Optional<CampaignOutboxEvent> findPendingByIdForUpdateSkipLocked(UUID eventId) {
        var rows = jdbc.query("""
                SELECT event_id, aggregate_type, aggregate_id, campaign_revision,
                       event_action, topic, payload::text AS payload, status,
                       created_at, published_at, attempt_count, last_attempt_at
                FROM campaign_outbox
                WHERE event_id = :eventId AND status = 'PENDING'
                FOR UPDATE SKIP LOCKED
                """, new MapSqlParameterSource("eventId", eventId), CampaignOutboxRepository::mapEvent);
        return rows.stream().findFirst();
    }

    public void markFailed(UUID eventId, Instant attemptedAt) {
        int rows = jdbc.update("""
                UPDATE campaign_outbox
                SET attempt_count = attempt_count + 1,
                    last_attempt_at = :attemptedAt
                WHERE event_id = :eventId AND status = 'PENDING'
                """, attemptParameters(eventId, attemptedAt));
        requireOneRow(rows, "record failed campaign outbox attempt");
    }

    public void markPublished(UUID eventId, Instant attemptedAt) {
        int rows = jdbc.update("""
                UPDATE campaign_outbox
                SET status = 'PUBLISHED',
                    attempt_count = attempt_count + 1,
                    last_attempt_at = :attemptedAt,
                    published_at = :attemptedAt
                WHERE event_id = :eventId AND status = 'PENDING'
                """, attemptParameters(eventId, attemptedAt));
        requireOneRow(rows, "publish campaign outbox event");
    }

    public long count() {
        Long count = jdbc.queryForObject(
                "SELECT COUNT(*) FROM campaign_outbox", new MapSqlParameterSource(), Long.class);
        return count == null ? 0 : count;
    }

    private static MapSqlParameterSource attemptParameters(UUID eventId, Instant attemptedAt) {
        return new MapSqlParameterSource()
                .addValue("eventId", eventId)
                .addValue("attemptedAt", Timestamp.from(attemptedAt));
    }

    private static CampaignOutboxEvent mapEvent(ResultSet result, int row) throws SQLException {
        Timestamp publishedAt = result.getTimestamp("published_at");
        Timestamp lastAttemptAt = result.getTimestamp("last_attempt_at");
        return new CampaignOutboxEvent(
                result.getObject("event_id", UUID.class),
                result.getString("aggregate_type"),
                result.getObject("aggregate_id", UUID.class),
                result.getLong("campaign_revision"),
                CampaignAction.valueOf(result.getString("event_action")),
                result.getString("topic"),
                result.getString("payload"),
                CampaignOutboxStatus.valueOf(result.getString("status")),
                result.getTimestamp("created_at").toInstant(),
                publishedAt == null ? null : publishedAt.toInstant(),
                result.getInt("attempt_count"),
                lastAttemptAt == null ? null : lastAttemptAt.toInstant());
    }

    private static void requireOneRow(int rows, String operation) {
        if (rows != 1) throw new IllegalStateException(operation + " affected " + rows + " rows");
    }
}
