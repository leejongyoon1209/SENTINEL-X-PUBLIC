package io.sentinelx.core.response;

import io.sentinelx.core.campaign.IpAddresses;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Component
public class CampaignSnapshotParser {
    private static final Set<String> FIELDS = Set.of(
            "event_id", "schema_name", "schema_version", "event_type", "event_action",
            "occurred_at", "published_at", "campaign_id", "revision", "tenant_id", "attack_family",
            "campaign_status", "attack_stage", "first_detection_at", "last_detection_at", "detection_count",
            "observed_patterns", "max_unique_failed_accounts", "risk_score", "severity", "risk_factors",
            "response_targets", "anchor_detection_id", "latest_detection_id", "source_event_id",
            "feature_snapshot_id", "source_service", "environment");
    private final ObjectMapper mapper;

    public CampaignSnapshotParser(ObjectMapper mapper) { this.mapper = mapper; }

    public CampaignSnapshot parse(String payload) {
        try {
            JsonNode root = mapper.readTree(payload);
            if (root == null || !root.isObject()) throw new IllegalArgumentException("campaign payload must be an object");
            var names = new HashSet<String>();
            root.propertyNames().forEach(names::add);
            if (!FIELDS.containsAll(names)) throw new IllegalArgumentException("unsupported campaign field");
            constant(root, "schema_name", "sentinel.security-campaign.event");
            if (integer(root, "schema_version") != 2) throw new IllegalArgumentException("unsupported campaign schema version");
            constant(root, "event_type", "SECURITY_CAMPAIGN_SNAPSHOT");
            var targets = new TreeSet<String>();
            JsonNode values = required(root, "response_targets");
            if (!values.isArray()) throw new IllegalArgumentException("response_targets must be an array");
            for (JsonNode target : values) {
                if (!target.isObject() || target.size() != 2) throw new IllegalArgumentException("invalid response target");
                constant(target, "type", "SOURCE_IP");
                targets.add(IpAddresses.canonical(text(target, "value")));
            }
            return new CampaignSnapshot(
                    UUID.fromString(text(root, "event_id")), UUID.fromString(text(root, "campaign_id")),
                    integer(root, "revision"), UUID.fromString(text(root, "tenant_id")),
                    text(root, "attack_family"), text(root, "campaign_status"), text(root, "attack_stage"),
                    integer(root, "risk_score"), text(root, "severity"), Instant.parse(text(root, "occurred_at")),
                    new ArrayList<>(targets));
        } catch (IllegalArgumentException exception) {
            throw exception;
        } catch (RuntimeException exception) {
            throw new IllegalArgumentException("invalid campaign event", exception);
        }
    }

    private static JsonNode required(JsonNode node, String field) {
        JsonNode value = node.get(field);
        if (value == null || value.isNull()) throw new IllegalArgumentException("missing " + field);
        return value;
    }
    private static String text(JsonNode node, String field) {
        JsonNode value = required(node, field);
        if (!value.isTextual() || value.asText().isBlank()) throw new IllegalArgumentException("invalid " + field);
        return value.asText();
    }
    private static int integer(JsonNode node, String field) {
        JsonNode value = required(node, field);
        if (!value.isIntegralNumber()) throw new IllegalArgumentException("invalid " + field);
        return value.intValue();
    }
    private static void constant(JsonNode node, String field, String expected) {
        if (!expected.equals(text(node, field))) throw new IllegalArgumentException("unsupported " + field);
    }
}
