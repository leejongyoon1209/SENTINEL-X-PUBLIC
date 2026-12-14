package io.sentinelx.core.campaign;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.PreparedStatementCallback;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
@ConditionalOnProperty(name = "sentinel.campaign.enabled", matchIfMissing = true)
public class CampaignRepository {
    private static final String COLUMNS = """
            campaign_id, tenant_id, attack_family, status, attack_stage,
            first_detection_at, last_detection_at, anchor_detection_id,
            latest_detection_id, latest_source_event_id, latest_feature_snapshot_id,
            detection_count, observed_patterns, max_unique_failed_accounts,
            risk_score, severity, risk_factors, response_targets, revision, created_at, updated_at, closed_at
            """;

    private final NamedParameterJdbcTemplate jdbc;

    public CampaignRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public void lockScope(UUID tenantId, AttackFamily family) {
        String scope = tenantId + ":" + family;
        jdbc.getJdbcTemplate().execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(?, 0))",
                (PreparedStatementCallback<Void>) statement -> {
                    statement.setString(1, scope);
                    statement.execute();
                    return null;
                });
    }

    public boolean detectionExists(UUID detectionId) {
        return Boolean.TRUE.equals(jdbc.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM campaign_detection WHERE detection_event_id = :id)",
                new MapSqlParameterSource("id", detectionId), Boolean.class));
    }

    public List<Campaign> findOpenByScopeForUpdate(UUID tenantId, AttackFamily family) {
        return jdbc.query(
                "SELECT " + COLUMNS + " FROM security_campaign "
                        + "WHERE tenant_id = :tenant AND attack_family = :family "
                        + "AND status IN ('ACTIVE', 'ESCALATED') "
                        + "ORDER BY last_detection_at DESC FOR UPDATE",
                new MapSqlParameterSource()
                        .addValue("tenant", tenantId)
                        .addValue("family", family.name()),
                CampaignRepository::mapCampaign);
    }

    public Optional<Campaign> findByIdForUpdate(UUID campaignId) {
        var rows = jdbc.query(
                "SELECT " + COLUMNS + " FROM security_campaign WHERE campaign_id = :id FOR UPDATE",
                new MapSqlParameterSource("id", campaignId),
                CampaignRepository::mapCampaign);
        return rows.stream().findFirst();
    }

    public List<UUID> findClosableIds(Instant cutoff) {
        return jdbc.query(
                "SELECT campaign_id FROM security_campaign "
                        + "WHERE status IN ('ACTIVE', 'ESCALATED') AND last_detection_at <= :cutoff "
                        + "ORDER BY last_detection_at, campaign_id",
                new MapSqlParameterSource("cutoff", Timestamp.from(cutoff)),
                (result, row) -> result.getObject("campaign_id", UUID.class));
    }

    public void insertCampaign(Campaign campaign) {
        int rows = jdbc.update("""
                INSERT INTO security_campaign (
                    campaign_id, tenant_id, attack_family, status, attack_stage,
                    first_detection_at, last_detection_at, anchor_detection_id,
                    latest_detection_id, latest_source_event_id, latest_feature_snapshot_id,
                    detection_count, observed_patterns, max_unique_failed_accounts,
                    risk_score, severity, risk_factors, response_targets, revision, created_at, updated_at, closed_at
                ) VALUES (
                    :campaignId, :tenantId, :attackFamily, :status, :attackStage,
                    :firstDetectionAt, :lastDetectionAt, :anchorDetectionId,
                    :latestDetectionId, :latestSourceEventId, :latestFeatureSnapshotId,
                    :detectionCount, :observedPatterns, :maxUniqueFailedAccounts,
                    :riskScore, :severity, :riskFactors, :responseTargets, :revision, :createdAt, :updatedAt, :closedAt
                )
                """, parameters(campaign));
        requireOneRow(rows, "insert campaign");
    }

    public void updateCampaign(Campaign campaign) {
        var parameters = parameters(campaign).addValue("previousRevision", campaign.revision() - 1);
        int rows = jdbc.update("""
                UPDATE security_campaign SET
                    status = :status,
                    attack_stage = :attackStage,
                    first_detection_at = :firstDetectionAt,
                    last_detection_at = :lastDetectionAt,
                    latest_detection_id = :latestDetectionId,
                    latest_source_event_id = :latestSourceEventId,
                    latest_feature_snapshot_id = :latestFeatureSnapshotId,
                    detection_count = :detectionCount,
                    observed_patterns = :observedPatterns,
                    max_unique_failed_accounts = :maxUniqueFailedAccounts,
                    risk_score = :riskScore,
                    severity = :severity,
                    risk_factors = :riskFactors,
                    response_targets = :responseTargets,
                    revision = :revision,
                    updated_at = :updatedAt,
                    closed_at = :closedAt
                WHERE campaign_id = :campaignId AND revision = :previousRevision
                """, parameters);
        requireOneRow(rows, "update campaign");
    }

    public void insertDetection(DetectionEvent detection, UUID campaignId, Instant processedAt) {
        int rows = jdbc.update("""
                INSERT INTO campaign_detection (
                    detection_event_id, campaign_id, detection_variant, occurred_at,
                    processed_at, source_event_id, feature_snapshot_id, source_ip,
                    matched_rules, reason_codes, evidence, explanation_available
                ) VALUES (
                    :detectionId, :campaignId, :variant, :occurredAt,
                    :processedAt, :sourceEventId, :featureSnapshotId, :sourceIp,
                    :matchedRules, :reasonCodes, CAST(:evidence AS JSONB), TRUE
                )
                """, new MapSqlParameterSource()
                .addValue("detectionId", detection.eventId())
                .addValue("campaignId", campaignId)
                .addValue("variant", detection.variant().name())
                .addValue("occurredAt", Timestamp.from(detection.occurredAt()))
                .addValue("processedAt", Timestamp.from(processedAt))
                .addValue("sourceEventId", detection.sourceEventId())
                .addValue("featureSnapshotId", detection.featureSnapshotId())
                .addValue("sourceIp", detection.sourceIp())
                .addValue("matchedRules", String.join(",", detection.matchedRules()))
                .addValue("reasonCodes", String.join(",", detection.reasonCodes()))
                .addValue("evidence", detection.evidenceJson()));
        requireOneRow(rows, "insert campaign detection");
    }

    public long campaignCount() {
        Long count = jdbc.queryForObject("SELECT COUNT(*) FROM security_campaign", new MapSqlParameterSource(), Long.class);
        return count == null ? 0 : count;
    }

    public long detectionCount() {
        Long count = jdbc.queryForObject("SELECT COUNT(*) FROM campaign_detection", new MapSqlParameterSource(), Long.class);
        return count == null ? 0 : count;
    }

    private static MapSqlParameterSource parameters(Campaign campaign) {
        return new MapSqlParameterSource()
                .addValue("campaignId", campaign.campaignId())
                .addValue("tenantId", campaign.tenantId())
                .addValue("attackFamily", campaign.attackFamily().name())
                .addValue("status", campaign.status().name())
                .addValue("attackStage", campaign.attackStage().name())
                .addValue("firstDetectionAt", Timestamp.from(campaign.firstDetectionAt()))
                .addValue("lastDetectionAt", Timestamp.from(campaign.lastDetectionAt()))
                .addValue("anchorDetectionId", campaign.anchorDetectionId())
                .addValue("latestDetectionId", campaign.latestDetectionId())
                .addValue("latestSourceEventId", campaign.latestSourceEventId())
                .addValue("latestFeatureSnapshotId", campaign.latestFeatureSnapshotId())
                .addValue("detectionCount", campaign.detectionCount())
                .addValue("observedPatterns", join(campaign.observedPatterns()))
                .addValue("maxUniqueFailedAccounts", campaign.maxUniqueFailedAccounts())
                .addValue("riskScore", campaign.riskScore())
                .addValue("severity", campaign.severity().name())
                .addValue("riskFactors", join(campaign.riskFactors()))
                .addValue("responseTargets", String.join(",", campaign.responseTargets()))
                .addValue("revision", campaign.revision())
                .addValue("createdAt", Timestamp.from(campaign.createdAt()))
                .addValue("updatedAt", Timestamp.from(campaign.updatedAt()))
                .addValue("closedAt", campaign.closedAt() == null ? null : Timestamp.from(campaign.closedAt()));
    }

    private static Campaign mapCampaign(ResultSet result, int row) throws SQLException {
        Timestamp closedAt = result.getTimestamp("closed_at");
        return new Campaign(
                result.getObject("campaign_id", UUID.class),
                result.getObject("tenant_id", UUID.class),
                AttackFamily.valueOf(result.getString("attack_family")),
                CampaignStatus.valueOf(result.getString("status")),
                AttackStage.valueOf(result.getString("attack_stage")),
                result.getTimestamp("first_detection_at").toInstant(),
                result.getTimestamp("last_detection_at").toInstant(),
                result.getObject("anchor_detection_id", UUID.class),
                result.getObject("latest_detection_id", UUID.class),
                result.getObject("latest_source_event_id", UUID.class),
                result.getObject("latest_feature_snapshot_id", UUID.class),
                result.getInt("detection_count"),
                parseEnums(result.getString("observed_patterns"), AttackPattern.class),
                result.getInt("max_unique_failed_accounts"),
                result.getInt("risk_score"),
                Severity.valueOf(result.getString("severity")),
                parseEnums(result.getString("risk_factors"), RiskFactor.class),
                parseStrings(result.getString("response_targets")),
                result.getLong("revision"),
                result.getTimestamp("created_at").toInstant(),
                result.getTimestamp("updated_at").toInstant(),
                closedAt == null ? null : closedAt.toInstant());
    }

    private static String join(Set<? extends Enum<?>> values) {
        return values.stream().map(Enum::name).collect(Collectors.joining(","));
    }

    private static <E extends Enum<E>> Set<E> parseEnums(String value, Class<E> type) {
        if (value == null || value.isBlank()) return Collections.emptySet();
        var result = EnumSet.noneOf(type);
        Arrays.stream(value.split(",")).map(name -> Enum.valueOf(type, name)).forEach(result::add);
        return result;
    }

    private static Set<String> parseStrings(String value) {
        if (value == null || value.isBlank()) return Set.of();
        return Arrays.stream(value.split(",")).collect(Collectors.toCollection(java.util.TreeSet::new));
    }

    private static void requireOneRow(int rows, String operation) {
        if (rows != 1) throw new IllegalStateException(operation + " affected " + rows + " rows");
    }
}
