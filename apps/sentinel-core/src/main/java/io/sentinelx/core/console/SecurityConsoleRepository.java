package io.sentinelx.core.console;

import static io.sentinelx.core.console.SecurityConsoleModels.*;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Repository;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Repository
@ConditionalOnProperty(name = "sentinel.console.enabled", matchIfMissing = true)
public class SecurityConsoleRepository {
    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper objectMapper;

    public SecurityConsoleRepository(NamedParameterJdbcTemplate jdbc, ObjectMapper objectMapper) {
        this.jdbc = jdbc;
        this.objectMapper = objectMapper;
    }

    public Overview overview(UUID tenantId, Instant now) {
        return jdbc.queryForObject("""
                SELECT
                  COUNT(*) FILTER (WHERE status IN ('ACTIVE','ESCALATED')) AS active_campaigns,
                  COUNT(*) FILTER (WHERE status IN ('ACTIVE','ESCALATED') AND severity='CRITICAL') AS critical_campaigns,
                  (SELECT COUNT(*) FROM (
                    SELECT DISTINCT ON (rc.target_type,rc.target_value,rc.scope)
                           rr.result,rr.expires_at
                    FROM response_result rr JOIN response_command rc ON rc.command_id=rr.command_id
                    WHERE rc.tenant_id=:tenant
                    ORDER BY rc.target_type,rc.target_value,rc.scope,rr.executed_at DESC,rr.event_id ASC
                  ) latest WHERE latest.result='APPLIED' AND latest.expires_at>:now) AS active_responses
                FROM security_campaign WHERE tenant_id=:tenant
                """, parameters(tenantId).addValue("now", Timestamp.from(now)),
                (rs, row) -> new Overview(rs.getLong("active_campaigns"), rs.getLong("critical_campaigns"),
                        rs.getLong("active_responses")));
    }

    public long campaignCount(UUID tenantId) {
        Long count = jdbc.queryForObject("SELECT COUNT(*) FROM security_campaign WHERE tenant_id=:tenant",
                parameters(tenantId), Long.class);
        return count == null ? 0 : count;
    }

    public List<CampaignSummary> campaigns(UUID tenantId, int page, int size, Instant now) {
        var params = parameters(tenantId).addValue("limit", size).addValue("offset", page * size)
                .addValue("now", Timestamp.from(now));
        return jdbc.query("""
                SELECT c.campaign_id,c.attack_family,c.status,c.attack_stage,c.risk_score,c.severity,
                       c.first_detection_at,c.last_detection_at,c.detection_count,
                       d.decision_action,d.reason_codes,rr.result,rr.expires_at
                FROM security_campaign c
                LEFT JOIN LATERAL (
                  SELECT source_campaign_event_id,decision_action,reason_codes
                  FROM response_decision WHERE campaign_id=c.campaign_id AND tenant_id=c.tenant_id
                  ORDER BY campaign_revision DESC,source_campaign_event_id ASC LIMIT 1
                ) d ON true
                LEFT JOIN LATERAL (
                  SELECT command_id FROM response_command
                  WHERE campaign_id=c.campaign_id AND tenant_id=c.tenant_id
                  ORDER BY campaign_revision DESC,issued_at DESC,command_id ASC LIMIT 1
                ) rc ON true
                LEFT JOIN response_result rr ON rr.command_id=rc.command_id
                WHERE c.tenant_id=:tenant
                ORDER BY CASE WHEN c.status='CLOSED' THEN 1 ELSE 0 END,
                         c.risk_score DESC,c.last_detection_at DESC,c.campaign_id ASC
                LIMIT :limit OFFSET :offset
                """, params, (rs, row) -> new CampaignSummary(
                uuid(rs, "campaign_id"), rs.getString("attack_family"), rs.getString("status"),
                rs.getString("attack_stage"), rs.getInt("risk_score"), rs.getString("severity"),
                instant(rs, "first_detection_at"), instant(rs, "last_detection_at"),
                rs.getInt("detection_count"), responseSummary(rs, now)));
    }

    public Optional<CampaignView> campaign(UUID tenantId, UUID campaignId) {
        return jdbc.query("""
                SELECT campaign_id,attack_family,status,attack_stage,risk_score,severity,
                       first_detection_at,last_detection_at,detection_count,revision
                FROM security_campaign WHERE tenant_id=:tenant AND campaign_id=:campaign
                """, parameters(tenantId).addValue("campaign", campaignId), (rs, row) -> new CampaignView(
                uuid(rs, "campaign_id"), rs.getString("attack_family"), rs.getString("status"),
                rs.getString("attack_stage"), rs.getInt("risk_score"), rs.getString("severity"),
                instant(rs, "first_detection_at"), instant(rs, "last_detection_at"),
                rs.getInt("detection_count"), rs.getLong("revision"))).stream().findFirst();
    }

    public List<String> riskFactors(UUID tenantId, UUID campaignId) {
        String factors = jdbc.queryForObject(
                "SELECT risk_factors FROM security_campaign WHERE tenant_id=:tenant AND campaign_id=:campaign",
                parameters(tenantId).addValue("campaign", campaignId), String.class);
        return split(factors);
    }

    public DetectionSummary detectionSummary(UUID tenantId, UUID campaignId) {
        var counts = new LinkedHashMap<String, Long>();
        jdbc.query("""
                SELECT cd.detection_variant,COUNT(*) AS total
                FROM campaign_detection cd JOIN security_campaign c ON c.campaign_id=cd.campaign_id
                WHERE c.tenant_id=:tenant AND c.campaign_id=:campaign
                GROUP BY cd.detection_variant ORDER BY cd.detection_variant
                """, parameters(tenantId).addValue("campaign", campaignId), rs -> {
            counts.put(rs.getString("detection_variant"), rs.getLong("total"));
        });
        long total = counts.values().stream().mapToLong(Long::longValue).sum();
        return new DetectionSummary(total, counts);
    }

    public long detectionCount(UUID tenantId, UUID campaignId) {
        Long count = jdbc.queryForObject("""
                SELECT COUNT(*) FROM campaign_detection cd
                JOIN security_campaign c ON c.campaign_id=cd.campaign_id
                WHERE c.tenant_id=:tenant AND c.campaign_id=:campaign
                """, parameters(tenantId).addValue("campaign", campaignId), Long.class);
        return count == null ? 0 : count;
    }

    public List<DetectionView> detections(UUID tenantId, UUID campaignId, int page, int size) {
        return jdbc.query("""
                SELECT cd.detection_event_id,cd.occurred_at,cd.detection_variant,cd.matched_rules,
                       cd.reason_codes,cd.source_ip,cd.explanation_available,cd.evidence::text AS evidence
                FROM campaign_detection cd JOIN security_campaign c ON c.campaign_id=cd.campaign_id
                WHERE c.tenant_id=:tenant AND c.campaign_id=:campaign
                ORDER BY cd.occurred_at DESC,cd.detection_event_id ASC
                LIMIT :limit OFFSET :offset
                """, parameters(tenantId).addValue("campaign", campaignId).addValue("limit", size)
                .addValue("offset", page * size), this::mapDetection);
    }

    public Optional<DecisionView> latestDecision(UUID tenantId, UUID campaignId) {
        return jdbc.query("""
                SELECT source_campaign_event_id,campaign_revision,decision_action,reason_codes,target_count,decided_at
                FROM response_decision WHERE tenant_id=:tenant AND campaign_id=:campaign
                ORDER BY campaign_revision DESC,source_campaign_event_id ASC LIMIT 1
                """, parameters(tenantId).addValue("campaign", campaignId), (rs, row) -> new DecisionView(
                uuid(rs, "source_campaign_event_id"), rs.getLong("campaign_revision"),
                rs.getString("decision_action"), split(rs.getString("reason_codes")),
                rs.getInt("target_count"), instant(rs, "decided_at"))).stream().findFirst();
    }

    public List<CommandExecutionView> commands(UUID tenantId, UUID campaignId, Instant now) {
        return jdbc.query("""
                SELECT DISTINCT ON (rc.target_type,rc.target_value,rc.scope)
                       rc.command_id,rc.campaign_revision,rc.action,rc.target_type,rc.target_value,rc.scope,
                       rc.issued_at,rc.expires_at AS command_expires_at,
                       COALESCE((o.payload->>'limit')::integer,0) AS policy_limit,
                       COALESCE((o.payload->>'window_seconds')::integer,0) AS window_seconds,
                       COALESCE((o.payload->>'ttl_seconds')::integer,0) AS ttl_seconds,
                       rr.result,rr.effective_action,rr.executed_at,rr.expires_at,rr.reason_code
                FROM response_command rc
                LEFT JOIN response_command_outbox o ON o.command_id=rc.command_id
                LEFT JOIN response_result rr ON rr.command_id=rc.command_id
                WHERE rc.tenant_id=:tenant AND rc.campaign_id=:campaign
                ORDER BY rc.target_type,rc.target_value,rc.scope,rc.campaign_revision DESC,rc.command_id ASC
                LIMIT 100
                """, parameters(tenantId).addValue("campaign", campaignId),
                (rs, row) -> mapCommand(rs, now));
    }

    private DetectionView mapDetection(ResultSet rs, int row) throws SQLException {
        String evidence = rs.getString("evidence");
        JsonNode evidenceNode = null;
        if (evidence != null) {
            try {
                evidenceNode = objectMapper.readTree(evidence);
            } catch (RuntimeException exception) {
                throw new SQLException("persisted detection evidence is invalid", exception);
            }
        }
        return new DetectionView(uuid(rs, "detection_event_id"), instant(rs, "occurred_at"),
                rs.getString("detection_variant"), split(rs.getString("matched_rules")),
                split(rs.getString("reason_codes")), rs.getString("source_ip"),
                rs.getBoolean("explanation_available"), evidenceNode);
    }

    private static CommandExecutionView mapCommand(ResultSet rs, Instant now) throws SQLException {
        Instant resultExpiry = nullableInstant(rs, "expires_at");
        String result = rs.getString("result");
        String enforcement = result == null ? "NOT_EXECUTED"
                : "APPLIED".equals(result) && resultExpiry != null && now.isBefore(resultExpiry) ? "ACTIVE"
                : "APPLIED".equals(result) ? "NO_LONGER_ACTIVE" : "INACTIVE";
        return new CommandExecutionView(uuid(rs, "command_id"), rs.getLong("campaign_revision"),
                rs.getString("action"), rs.getString("target_type"), rs.getString("target_value"),
                rs.getString("scope"), rs.getInt("policy_limit"), rs.getInt("window_seconds"),
                rs.getInt("ttl_seconds"), instant(rs, "issued_at"), result,
                rs.getString("effective_action"), nullableInstant(rs, "executed_at"), resultExpiry,
                rs.getString("reason_code"), enforcement);
    }

    private static ResponseSummary responseSummary(ResultSet rs, Instant now) throws SQLException {
        String decision = rs.getString("decision_action");
        String result = rs.getString("result");
        Instant expiry = nullableInstant(rs, "expires_at");
        String enforcement = result == null ? "NOT_EXECUTED"
                : "APPLIED".equals(result) && expiry != null && now.isBefore(expiry) ? "ACTIVE"
                : "APPLIED".equals(result) ? "NO_LONGER_ACTIVE" : "INACTIVE";
        return decision == null ? null : new ResponseSummary(decision, split(rs.getString("reason_codes")), result, enforcement);
    }

    private static MapSqlParameterSource parameters(UUID tenantId) {
        return new MapSqlParameterSource("tenant", tenantId);
    }

    private static UUID uuid(ResultSet rs, String column) throws SQLException {
        return rs.getObject(column, UUID.class);
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        return rs.getTimestamp(column).toInstant();
    }

    private static Instant nullableInstant(ResultSet rs, String column) throws SQLException {
        Timestamp value = rs.getTimestamp(column);
        return value == null ? null : value.toInstant();
    }

    private static List<String> split(String value) {
        if (value == null || value.isBlank()) return List.of();
        return Arrays.stream(value.split(",")).filter(item -> !item.isBlank()).sorted().toList();
    }
}
