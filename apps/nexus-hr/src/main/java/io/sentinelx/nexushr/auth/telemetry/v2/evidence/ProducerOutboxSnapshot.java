package io.sentinelx.nexushr.auth.telemetry.v2.evidence;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;

/** Explicitly constructed offline/test adapter; no bean, endpoint, scheduler or DB connection. */
public final class ProducerOutboxSnapshot {
    private final JdbcClient jdbc;

    public ProducerOutboxSnapshot(JdbcClient jdbc) { this.jdbc = jdbc; }

    public record Row(String source, UUID eventId, UUID runId, String payloadSha256,
            Instant createdAt, String status, int attemptCount) {}

    public record Counts(long created, long published, long pending, long failed,
            long rejected, long committedAttempts, long committedRetries) {}

    /** Caller owns an independently fenced consistent read transaction; this method cannot assert one. */
    public List<Row> read(UUID run, int limit) {
        if (run == null || limit < 1 || limit > 4096) throw new IllegalArgumentException("B1_SNAPSHOT_LIMIT");
        List<Row> rows = jdbc.sql("""
                SELECT 'AUTH' AS source,event_id,collection_run_id,payload_sha256,created_at,status,attempt_count
                FROM auth_telemetry_outbox WHERE collection_run_id=:run
                UNION ALL
                SELECT CASE topic WHEN 'sentinel.telemetry.v2.http-request' THEN 'HTTP_REQUEST'
                  WHEN 'sentinel.telemetry.v2.http-response' THEN 'HTTP_RESPONSE' ELSE 'UNSUPPORTED' END AS source,
                  event_id,collection_run_id,payload_sha256,created_at,status,attempt_count
                FROM http_telemetry_outbox WHERE collection_run_id=:run
                ORDER BY source,event_id LIMIT :limit
                """).param("run", run).param("limit", limit + 1).query((rs, index) -> new Row(
                rs.getString("source"), rs.getObject("event_id", UUID.class),
                rs.getObject("collection_run_id", UUID.class), rs.getString("payload_sha256"),
                rs.getTimestamp("created_at").toInstant(), rs.getString("status"), rs.getInt("attempt_count"))).list();
        if (rows.size() > limit) throw new IllegalStateException("B1_SNAPSHOT_TRUNCATED");
        if (rows.stream().anyMatch(row -> !row.runId().equals(run) || row.source().equals("UNSUPPORTED")))
            throw new IllegalStateException("B1_SNAPSHOT_BINDING");
        return List.copyOf(rows);
    }

    public static Counts counts(List<Row> rows, UUID run, String source) {
        if (rows.stream().anyMatch(row -> !run.equals(row.runId())))
            throw new IllegalArgumentException("B1_COUNTER_RUN_MISMATCH");
        var selected = rows.stream().filter(row -> row.source().equals(source)).toList();
        return new Counts(selected.stream().filter(row -> !row.status().equals("REJECTED")).count(),
                selected.stream().filter(row -> row.status().equals("PUBLISHED")).count(),
                selected.stream().filter(row -> row.status().equals("PENDING")).count(),
                selected.stream().filter(row -> row.status().equals("FAILED")).count(),
                selected.stream().filter(row -> row.status().equals("REJECTED")).count(),
                selected.stream().mapToLong(Row::attemptCount).sum(),
                selected.stream().mapToLong(row -> Math.max(0, row.attemptCount() - 1)).sum());
    }
}
