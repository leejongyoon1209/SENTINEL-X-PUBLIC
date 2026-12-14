package io.sentinelx.core.campaign;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class DetectionEventParserTests {
    private final DetectionEventParser parser = new DetectionEventParser(JsonMapper.builder().build());

    @Test
    void parsesSupportedV1AndUsesMaximumRelevantAccountSpreadEvidence() {
        DetectionEvent detection = parser.parse(validPayload());
        assertThat(detection.variant()).isEqualTo(DetectionVariant.DISTRIBUTED);
        assertThat(detection.uniqueFailedAccounts()).isEqualTo(20);
        assertThat(detection.occurredAt()).isEqualTo(CampaignTestSupport.START);
    }

    @Test
    void parsesV2SourceTargetWhileKeepingV1Compatible() {
        String v2 = validPayload().replace("\"schema_version\":1", "\"schema_version\":2")
                .replace("\"tenant_id\":\"40000000-0000-0000-0000-000000000001\",",
                        "\"tenant_id\":\"40000000-0000-0000-0000-000000000001\",\"source_ip\":\"2001:db8::1\",");
        assertThat(parser.parse(v2).sourceIp()).isEqualTo("2001:db8::1");
        assertThatThrownBy(() -> parser.parse(v2.replace("2001:db8::1", "attacker.example")))
                .isInstanceOf(DetectionRejectedException.class);
    }

    @Test
    void rejectsUnsupportedSchemaVersionTypeAndUnknownFields() {
        assertThatThrownBy(() -> parser.parse(validPayload().replace("\"schema_version\":1", "\"schema_version\":2")))
                .isInstanceOf(DetectionRejectedException.class);
        assertThatThrownBy(() -> parser.parse(validPayload().replace(
                "CREDENTIAL_STUFFING_RULE_DETECTION", "OTHER_DETECTION")))
                .isInstanceOf(DetectionRejectedException.class);
        assertThatThrownBy(() -> parser.parse(validPayload().replace(
                "\"environment\":\"test\"", "\"environment\":\"test\",\"password\":\"secret\"")))
                .isInstanceOf(DetectionRejectedException.class);
    }

    @Test
    void rejectsMissingIdsInvalidVariantAndMalformedSpreadEvidence() {
        assertThatThrownBy(() -> parser.parse(validPayload().replace(
                "\"event_id\":\"8307dbf9-a2cc-502c-9b7d-d7bfa021d306\",", "")))
                .isInstanceOf(DetectionRejectedException.class);
        assertThatThrownBy(() -> parser.parse(validPayload().replace("DISTRIBUTED", "UNKNOWN")))
                .isInstanceOf(DetectionRejectedException.class);
        assertThatThrownBy(() -> parser.parse(validPayload().replace("\"observed\":20", "\"observed\":-1")))
                .isInstanceOf(DetectionRejectedException.class);
    }

    private static String validPayload() {
        return """
                {
                  "event_id":"8307dbf9-a2cc-502c-9b7d-d7bfa021d306",
                  "schema_name":"sentinel.credential-stuffing.rule-detection",
                  "schema_version":1,
                  "event_type":"CREDENTIAL_STUFFING_RULE_DETECTION",
                  "occurred_at":"2026-08-09T06:00:00Z",
                  "detected_at":"2026-08-09T06:00:01Z",
                  "feature_snapshot_id":"b6768716-f496-5a2b-8ca5-9ac0e1bfd94c",
                  "source_event_id":"8f0a916d-b468-58ff-b356-662623fc9358",
                  "request_id":"request-12",
                  "trace_id":null,
                  "tenant_id":"40000000-0000-0000-0000-000000000001",
                  "detection_type":"CREDENTIAL_STUFFING",
                  "detection_variant":"DISTRIBUTED",
                  "detector_id":"credential-stuffing-rule-detector",
                  "detector_version":"1",
                  "matched_rules":["CREDENTIAL_STUFFING_DISTRIBUTED_V1"],
                  "reason_codes":["HIGH_ACCOUNT_SPREAD"],
                  "evidence":[
                    {"rule_id":"CREDENTIAL_STUFFING_DISTRIBUTED_V1","metric":"unique_accounts_failed_5m","observed":8,"operator":">=","threshold":8},
                    {"rule_id":"CREDENTIAL_STUFFING_DISTRIBUTED_V1","metric":"tenant_unique_failed_accounts_5m","observed":20,"operator":">=","threshold":15}
                  ],
                  "source_service":"detection-service",
                  "environment":"test"
                }
                """;
    }
}
