package io.sentinelx.core.campaign;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Component
public class DetectionEventParser {
    private static final Set<String> ALLOWED_FIELDS = Set.of(
            "event_id", "schema_name", "schema_version", "event_type", "occurred_at", "detected_at",
            "feature_snapshot_id", "source_event_id", "request_id", "trace_id", "tenant_id",
            "detection_type", "detection_variant", "detector_id", "detector_version", "matched_rules",
            "reason_codes", "evidence", "source_service", "environment", "source_ip");
    private static final Set<String> SPREAD_METRICS = Set.of(
            "unique_accounts_failed_5m", "tenant_unique_failed_accounts_5m");
    private static final Set<String> ALLOWED_ENVIRONMENTS = Set.of("local", "test", "lab", "staging", "production");
    private static final Set<String> EVIDENCE_FIELDS = Set.of("rule_id", "metric", "observed", "operator", "threshold");
    private static final Set<String> RULES = Set.of(
            "CREDENTIAL_STUFFING_CONCENTRATED_V1",
            "CREDENTIAL_STUFFING_DISTRIBUTED_V1",
            "CREDENTIAL_STUFFING_SUCCESS_TRANSITION_V1");
    private static final Set<String> REASONS = Set.of(
            "HIGH_ACCOUNT_SPREAD", "HIGH_FAILURE_RATIO", "HIGH_ATTEMPT_VELOCITY",
            "HIGH_FAILURE_VOLUME", "DISTRIBUTED_FAILURE_SOURCES", "SUCCESS_AFTER_BROAD_FAILURE");
    private static final Set<String> METRICS = Set.of(
            "auth_attempt_count_5m", "failed_login_count_5m", "unique_accounts_failed_5m",
            "failure_rate_5m", "attempt_velocity_5m", "tenant_auth_attempt_count_5m",
            "tenant_failed_login_count_5m", "tenant_unique_failed_accounts_5m",
            "tenant_unique_failure_sources_5m", "tenant_failure_rate_5m",
            "recent_failure_count_before_success", "success_after_failure");

    private final ObjectMapper objectMapper;

    public DetectionEventParser(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public DetectionEvent parse(String payload) {
        try {
            JsonNode root = objectMapper.readTree(payload);
            if (root == null || !root.isObject()) reject("payload must be a JSON object");
            root.propertyNames().forEach(name -> {
                if (!ALLOWED_FIELDS.contains(name)) reject("unsupported field: " + name);
            });
            requireConstant(root, "schema_name", "sentinel.credential-stuffing.rule-detection");
            JsonNode schemaVersion = required(root, "schema_version");
            if (!schemaVersion.isIntegralNumber() || !Set.of(1, 2).contains(schemaVersion.intValue())) {
                reject("unsupported schema version");
            }
            requireConstant(root, "event_type", "CREDENTIAL_STUFFING_RULE_DETECTION");
            requireConstant(root, "detection_type", "CREDENTIAL_STUFFING");
            requireConstant(root, "detector_id", "credential-stuffing-rule-detector");
            requireConstant(root, "detector_version", "1");
            requireConstant(root, "source_service", "detection-service");
            requireText(root, "request_id");
            Instant.parse(requireText(root, "detected_at"));
            JsonNode traceId = root.get("trace_id");
            if (traceId == null || (!traceId.isNull() && !traceId.isTextual())) reject("invalid trace_id");
            String environment = requireText(root, "environment");
            if (!ALLOWED_ENVIRONMENTS.contains(environment)) reject("unsupported environment");
            var matchedRules = validateUniqueStringArray(root, "matched_rules", RULES);
            var reasonCodes = validateUniqueStringArray(root, "reason_codes", REASONS);
            JsonNode evidence = requireNonEmptyArray(root, "evidence");
            int accountSpread = extractAccountSpread(evidence);
            return new DetectionEvent(
                    UUID.fromString(requireText(root, "event_id")),
                    Instant.parse(requireText(root, "occurred_at")),
                    UUID.fromString(requireText(root, "feature_snapshot_id")),
                    UUID.fromString(requireText(root, "source_event_id")),
                    UUID.fromString(requireText(root, "tenant_id")),
                    DetectionVariant.valueOf(requireText(root, "detection_variant")),
                    accountSpread,
                    schemaVersion.intValue() == 2 ? IpAddresses.canonical(requireText(root, "source_ip")) : null,
                    matchedRules.stream().sorted().toList(), reasonCodes.stream().sorted().toList(), evidence.toString());
        } catch (DetectionRejectedException exception) {
            throw exception;
        } catch (RuntimeException exception) {
            throw new DetectionRejectedException("invalid detection event", exception);
        }
    }

    private static int extractAccountSpread(JsonNode evidence) {
        int maximum = 0;
        for (JsonNode item : evidence) {
            if (!item.isObject()) reject("evidence entries must be objects");
            item.propertyNames().forEach(name -> {
                if (!EVIDENCE_FIELDS.contains(name)) reject("unsupported evidence field: " + name);
            });
            if (!RULES.contains(requireText(item, "rule_id"))) reject("unsupported evidence rule");
            String metric = requireText(item, "metric");
            if (!METRICS.contains(metric)) reject("unsupported evidence metric");
            JsonNode observed = required(item, "observed");
            String operator = requireText(item, "operator");
            if (!Set.of(">=", "==").contains(operator)) reject("unsupported evidence operator");
            JsonNode threshold = required(item, "threshold");
            if ((!observed.isNumber() && !observed.isBoolean())
                    || (!threshold.isNumber() && !threshold.isBoolean())) {
                reject("evidence values must be numeric or boolean");
            }
            if (SPREAD_METRICS.contains(metric)) {
                if (!observed.isIntegralNumber() || observed.asInt() < 0) {
                    reject("account spread evidence must be a non-negative integer");
                }
                maximum = Math.max(maximum, observed.asInt());
            }
        }
        return maximum;
    }

    private static JsonNode requireNonEmptyArray(JsonNode root, String field) {
        JsonNode value = required(root, field);
        if (!value.isArray() || value.size() == 0) reject(field + " must be a non-empty array");
        return value;
    }

    private static Set<String> validateUniqueStringArray(JsonNode root, String field, Set<String> allowed) {
        JsonNode values = requireNonEmptyArray(root, field);
        var seen = new HashSet<String>();
        for (JsonNode value : values) {
            if (!value.isTextual() || !allowed.contains(value.asText()) || !seen.add(value.asText())) {
                reject("invalid or duplicate " + field);
            }
        }
        return Set.copyOf(seen);
    }

    private static void requireConstant(JsonNode root, String field, String expected) {
        if (!expected.equals(requireText(root, field))) reject("unsupported " + field);
    }

    private static String requireText(JsonNode root, String field) {
        JsonNode value = required(root, field);
        if (!value.isTextual() || value.asText().isBlank()) reject(field + " must be non-blank text");
        return value.asText();
    }

    private static JsonNode required(JsonNode root, String field) {
        JsonNode value = root.get(field);
        if (value == null || value.isNull()) reject("missing required field: " + field);
        return value;
    }

    private static void reject(String message) {
        throw new DetectionRejectedException(message);
    }
}
