package io.sentinelx.nexushr.auth.telemetry.v2.publication;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class AuthTelemetryOutboxRepository {
    private final JdbcClient jdbc;
    public AuthTelemetryOutboxRepository(JdbcClient jdbc) { this.jdbc = jdbc; }

    public void insert(UUID eventId, UUID runId, String topic, String key, String payload, Instant createdAt) {
        String hash = sha256(payload);
        jdbc.sql("""
                INSERT INTO auth_telemetry_outbox(event_id,collection_run_id,topic,partition_key,payload,
                    payload_sha256,status,created_at,next_attempt_at)
                VALUES (:id,:run,:topic,:key,:payload,:hash,'PENDING',:at,:at)
                ON CONFLICT (event_id) DO NOTHING
                """).param("id", eventId).param("run", runId).param("topic", topic).param("key", key)
                .param("payload", payload).param("hash", hash).param("at", Timestamp.from(createdAt)).update();
        Integer matches = jdbc.sql("""
                SELECT count(*) FROM auth_telemetry_outbox
                WHERE event_id=:id AND collection_run_id=:run AND topic=:topic AND partition_key=:key
                  AND payload_sha256=:hash AND payload=:payload
                """).param("id", eventId).param("run", runId).param("topic", topic).param("key", key)
                .param("hash", hash).param("payload", payload).query(Integer.class).single();
        if (matches != 1) throw new IllegalStateException("conflicting AUTH telemetry event identity");
    }

    public void reject(UUID eventId, UUID runId, String topic, String key, Instant at, String category) {
        jdbc.sql("""
                INSERT INTO auth_telemetry_outbox(event_id,collection_run_id,topic,partition_key,status,
                    created_at,last_failure_category)
                VALUES (:id,:run,:topic,:key,'REJECTED',:at,:category)
                ON CONFLICT (event_id) DO NOTHING
                """).param("id", eventId).param("run", runId).param("topic", topic).param("key", key)
                .param("at", Timestamp.from(at)).param("category", category).update();
    }

    public List<UUID> pendingIds(Instant now, int limit) {
        return jdbc.sql("""
                SELECT event_id FROM auth_telemetry_outbox
                WHERE status='PENDING' AND next_attempt_at<=:now ORDER BY created_at,event_id LIMIT :limit
                """).param("now", Timestamp.from(now)).param("limit", limit).query(UUID.class).list();
    }

    public List<UUID> pendingIds(UUID run, Instant now, int limit) {
        if (run == null || limit < 1 || limit > 4096) throw new IllegalArgumentException("B1_SELECTION_SCOPE");
        return jdbc.sql("""
                SELECT event_id FROM auth_telemetry_outbox
                WHERE collection_run_id=:run AND status='PENDING' AND next_attempt_at<=:now
                ORDER BY created_at,event_id LIMIT :limit
                """).param("run", run).param("now", Timestamp.from(now)).param("limit", limit).query(UUID.class).list();
    }

    public Optional<Pending> lock(UUID id) {
        return jdbc.sql("""
                SELECT event_id,collection_run_id,topic,partition_key,payload,payload_sha256,attempt_count
                FROM auth_telemetry_outbox WHERE event_id=:id AND status='PENDING' FOR UPDATE SKIP LOCKED
                """).param("id", id).query((rs, row) -> new Pending(rs.getObject("event_id", UUID.class),
                rs.getObject("collection_run_id", UUID.class), rs.getString("topic"),
                rs.getString("partition_key"), rs.getString("payload"), rs.getString("payload_sha256"),
                rs.getInt("attempt_count"))).optional();
    }

    public void published(UUID id, Instant at) {
        jdbc.sql("""
                UPDATE auth_telemetry_outbox SET status='PUBLISHED',attempt_count=attempt_count+1,
                    last_attempt_at=:at,published_at=:at,next_attempt_at=NULL,last_failure_category=NULL
                WHERE event_id=:id AND status='PENDING'
                """).param("id", id).param("at", Timestamp.from(at)).update();
    }

    public void failed(UUID id, Instant at, Instant next, boolean terminal, String category) {
        jdbc.sql("""
                UPDATE auth_telemetry_outbox SET status=:status,attempt_count=attempt_count+1,
                    last_attempt_at=:at,next_attempt_at=:next,last_failure_category=:category
                WHERE event_id=:id AND status='PENDING'
                """).param("id", id).param("status", terminal ? "FAILED" : "PENDING")
                .param("at", Timestamp.from(at)).param("next", terminal ? null : Timestamp.from(next))
                .param("category", category).update();
    }

    public Counts counts() {
        return jdbc.sql("""
                SELECT count(*) FILTER (WHERE status<>'REJECTED') AS created,
                  count(*) FILTER (WHERE status='PENDING') AS pending,
                  coalesce(sum(attempt_count),0) AS attempts,
                  count(*) FILTER (WHERE status='PUBLISHED') AS published,
                  coalesce(sum(greatest(attempt_count-1,0)),0) AS retries,
                  count(*) FILTER (WHERE status='FAILED') AS failed,
                  count(*) FILTER (WHERE status='REJECTED') AS rejected
                FROM auth_telemetry_outbox
                """).query((rs, row) -> new Counts(rs.getLong("created"), rs.getLong("pending"),
                rs.getLong("attempts"), rs.getLong("published"), rs.getLong("retries"),
                rs.getLong("failed"), rs.getLong("rejected"))).single();
    }
    /** Same accounting as counts(), explicitly bound to the enrolled research run. */
    public Counts counts(UUID run) {
        return jdbc.sql("""
                SELECT count(*) FILTER (WHERE status<>'REJECTED') AS created,
                  count(*) FILTER (WHERE status='PENDING') AS pending,
                  coalesce(sum(attempt_count),0) AS attempts,
                  count(*) FILTER (WHERE status='PUBLISHED') AS published,
                  coalesce(sum(greatest(attempt_count-1,0)),0) AS retries,
                  count(*) FILTER (WHERE status='FAILED') AS failed,
                  count(*) FILTER (WHERE status='REJECTED') AS rejected
                FROM auth_telemetry_outbox WHERE collection_run_id=:run
                """).param("run",run).query((rs,row)->new Counts(rs.getLong("created"),rs.getLong("pending"),
                rs.getLong("attempts"),rs.getLong("published"),rs.getLong("retries"),rs.getLong("failed"),rs.getLong("rejected"))).single();
    }

    private static String sha256(String payload) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(payload.getBytes(StandardCharsets.UTF_8))); }
        catch (java.security.NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }
    public record Pending(UUID eventId, UUID runId, String topic, String key, String payload,
            String payloadSha256, int attemptCount) {}
    public record Counts(long created, long pending, long attempts, long published, long retries,
            long failed, long rejected) {}
}
