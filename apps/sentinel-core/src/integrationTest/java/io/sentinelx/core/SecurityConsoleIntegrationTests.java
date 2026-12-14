package io.sentinelx.core;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.setup.MockMvcBuilders.webAppContextSetup;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.sql.Timestamp;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.context.WebApplicationContext;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
@Import(SecurityConsoleIntegrationTests.FixedClockConfiguration.class)
@SpringBootTest(properties = {
        "sentinel.campaign.consumer-enabled=false",
        "sentinel.campaign.close-sweep-enabled=false",
        "sentinel.campaign.outbox-publisher-enabled=false",
        "sentinel.response.policy-enabled=false",
        "sentinel.response.consumer-enabled=false",
        "sentinel.response.result-consumer-enabled=false",
        "sentinel.response.outbox-publisher-enabled=false",
        "management.health.kafka.enabled=false",
        "management.health.redis.enabled=false",
        "management.endpoint.health.group.readiness.include=readinessState,db"
})
class SecurityConsoleIntegrationTests {
    private static final UUID TENANT_A = UUID.fromString("40000000-0000-0000-0000-000000000001");
    private static final UUID TENANT_B = UUID.fromString("40000000-0000-0000-0000-000000000002");
    private static final Instant NOW = Instant.parse("2026-08-13T12:00:00Z");

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:18")
            .withDatabaseName("sentinel_core").withUsername("sentinel_core").withPassword("test-password");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
    }

    MockMvc mvc;
    @Autowired WebApplicationContext context;
    @Autowired JdbcTemplate jdbc;

    @BeforeEach
    void clean() {
        mvc = webAppContextSetup(context).apply(springSecurity()).build();
        jdbc.update("DELETE FROM response_result");
        jdbc.update("DELETE FROM response_command_outbox");
        jdbc.update("DELETE FROM response_command");
        jdbc.update("DELETE FROM response_decision");
        jdbc.update("DELETE FROM campaign_detection");
        jdbc.update("DELETE FROM security_campaign");
    }

    @Test
    void overviewCountsCurrentTenantAndExcludesExpiredAppliedResponse() throws Exception {
        UUID active = campaignId(1);
        UUID critical = campaignId(2);
        campaign(active, TENANT_A, "ACTIVE", 55, "HIGH", NOW.minusSeconds(300), NOW.minusSeconds(30));
        campaign(critical, TENANT_A, "ESCALATED", 80, "CRITICAL", NOW.minusSeconds(300), NOW.minusSeconds(20));
        campaign(campaignId(3), TENANT_A, "CLOSED", 80, "CRITICAL", NOW.minusSeconds(300), NOW.minusSeconds(10));
        campaign(campaignId(4), TENANT_B, "ACTIVE", 80, "CRITICAL", NOW.minusSeconds(300), NOW);
        campaign(campaignId(5), TENANT_A, "CLOSED", 55, "HIGH", NOW.minusSeconds(300), NOW.minusSeconds(10));
        response(active, TENANT_A, 1, "APPLIED", NOW.plusSeconds(60));
        response(critical, TENANT_A, 2, "APPLIED", NOW.minusSeconds(1));
        response(campaignId(5), TENANT_A, 3, "APPLIED", NOW.plusSeconds(120));

        mvc.perform(get("/api/security/overview").with(tenant(TENANT_A)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.activeCampaigns").value(2))
                .andExpect(jsonPath("$.criticalCampaigns").value(1))
                .andExpect(jsonPath("$.activeResponses").value(1));
    }

    @Test
    void campaignListIsPagedAndUsesClosedRiskTimeAndUuidTieBreakers() throws Exception {
        campaign(campaignId(3), TENANT_A, "CLOSED", 95, "CRITICAL", NOW.minusSeconds(500), NOW);
        campaign(campaignId(2), TENANT_A, "ACTIVE", 55, "HIGH", NOW.minusSeconds(500), NOW.minusSeconds(10));
        campaign(campaignId(1), TENANT_A, "ACTIVE", 55, "HIGH", NOW.minusSeconds(500), NOW.minusSeconds(10));

        mvc.perform(get("/api/security/campaigns?page=0&size=2").with(tenant(TENANT_A)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].campaignId").value(campaignId(1).toString()))
                .andExpect(jsonPath("$.items[1].campaignId").value(campaignId(2).toString()))
                .andExpect(jsonPath("$.page.totalElements").value(3))
                .andExpect(jsonPath("$.page.totalPages").value(2));

        mvc.perform(get("/api/security/campaigns?page=1&size=2").with(tenant(TENANT_A)))
                .andExpect(jsonPath("$.items[0].lifecycleStatus").value("CLOSED"));
        mvc.perform(get("/api/security/campaigns?size=101").with(tenant(TENANT_A)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void detailMapsRiskEvidenceAndSeparatesDecisionExecutionAndActivity() throws Exception {
        UUID campaign = campaignId(1);
        campaign(campaign, TENANT_A, "ACTIVE", 55, "HIGH", NOW.minusSeconds(300), NOW.minusSeconds(30));
        detection(campaign, detectionId(2), NOW.minusSeconds(90), "DISTRIBUTED");
        detection(campaign, detectionId(1), NOW.minusSeconds(90), "CONCENTRATED");
        response(campaign, TENANT_A, 1, "APPLIED", NOW.minusSeconds(1));

        mvc.perform(get("/api/security/campaigns/{id}", campaign).with(tenant(TENANT_A)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.riskExplanation.score").value(55))
                .andExpect(jsonPath("$.riskExplanation.severity").value("HIGH"))
                .andExpect(jsonPath("$.detectionSummary.total").value(2))
                .andExpect(jsonPath("$.recentDetections[0].detectionId").value(detectionId(1).toString()))
                .andExpect(jsonPath("$.recentDetections[0].primaryPattern").value("CONCENTRATED"))
                .andExpect(jsonPath("$.recentDetections[0].explanationAvailable").value(true))
                .andExpect(jsonPath("$.recentDetections[0].matchedRules[0]").value("CREDENTIAL_STUFFING_CONCENTRATED_V1"))
                .andExpect(jsonPath("$.recentDetections[0].evidence[0].metric").value("failure_rate_5m"))
                .andExpect(jsonPath("$.response.decision.action").value("TEMPORARY_RATE_LIMIT"))
                .andExpect(jsonPath("$.response.commands[0].executionResult").value("APPLIED"))
                .andExpect(jsonPath("$.response.commands[0].enforcementStatus").value("NO_LONGER_ACTIVE"));
    }

    @Test
    void laterAlertOnlyDecisionDoesNotEraseHistoricalAppliedExecution() throws Exception {
        UUID campaign = campaignId(1);
        campaign(campaign, TENANT_A, "CLOSED", 55, "HIGH", NOW.minusSeconds(900), NOW.minusSeconds(600));
        response(campaign, TENANT_A, 1, "APPLIED", NOW.minusSeconds(300));
        jdbc.update("""
                INSERT INTO response_decision(source_campaign_event_id,campaign_id,campaign_revision,tenant_id,
                  risk_score,severity,attack_stage,decision_action,reason_codes,target_count,decided_at)
                VALUES (?,?,3,?,55,'HIGH','CREDENTIAL_ATTACK','ALERT_ONLY','CAMPAIGN_CLOSED',0,?)
                """, UUID.randomUUID(), campaign, TENANT_A, Timestamp.from(NOW.minusSeconds(100)));

        mvc.perform(get("/api/security/campaigns/{id}", campaign).with(tenant(TENANT_A)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.response.decision.action").value("ALERT_ONLY"))
                .andExpect(jsonPath("$.response.commands[0].executionResult").value("APPLIED"))
                .andExpect(jsonPath("$.response.commands[0].enforcementStatus").value("NO_LONGER_ACTIVE"));
    }

    @Test
    void detectionPaginationUsesEventTimeThenStableIdentity() throws Exception {
        UUID campaign = campaignId(1);
        campaign(campaign, TENANT_A, "ACTIVE", 55, "HIGH", NOW.minusSeconds(300), NOW);
        detection(campaign, detectionId(2), NOW.minusSeconds(10), "DISTRIBUTED");
        detection(campaign, detectionId(1), NOW.minusSeconds(10), "CONCENTRATED");
        detection(campaign, detectionId(3), NOW.minusSeconds(20), "SUCCESS_TRANSITION");

        mvc.perform(get("/api/security/campaigns/{id}/detections?page=0&size=2", campaign).with(tenant(TENANT_A)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].detectionId").value(detectionId(1).toString()))
                .andExpect(jsonPath("$.items[1].detectionId").value(detectionId(2).toString()))
                .andExpect(jsonPath("$.page.totalElements").value(3));
    }

    @Test
    void legacyDetectionExplicitlyReportsThatExplanationWasNotPersisted() throws Exception {
        UUID campaign = campaignId(1);
        campaign(campaign, TENANT_A, "ACTIVE", 55, "HIGH", NOW.minusSeconds(300), NOW);
        jdbc.update("""
                INSERT INTO campaign_detection(detection_event_id,campaign_id,detection_variant,occurred_at,
                  processed_at,source_event_id,feature_snapshot_id,source_ip)
                VALUES (?,?,?,?,?,?,?,?)
                """, detectionId(1), campaign, "CONCENTRATED", Timestamp.from(NOW.minusSeconds(10)),
                Timestamp.from(NOW.minusSeconds(9)), UUID.randomUUID(), UUID.randomUUID(), "192.0.2.10");

        mvc.perform(get("/api/security/campaigns/{id}", campaign).with(tenant(TENANT_A)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.recentDetections[0].explanationAvailable").value(false))
                .andExpect(jsonPath("$.recentDetections[0].matchedRules").isEmpty())
                .andExpect(jsonPath("$.recentDetections[0].reasonCodes").isEmpty())
                .andExpect(jsonPath("$.recentDetections[0].evidence").doesNotExist());
    }

    @Test
    void tenantScopedLookupMakesForeignAndMissingCampaignsIndistinguishable() throws Exception {
        UUID foreign = campaignId(9);
        campaign(foreign, TENANT_B, "ACTIVE", 55, "HIGH", NOW.minusSeconds(30), NOW);

        mvc.perform(get("/api/security/campaigns/{id}", foreign).with(tenant(TENANT_A)))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("CAMPAIGN_NOT_FOUND"));
        mvc.perform(get("/api/security/campaigns/{id}", campaignId(8)).with(tenant(TENANT_A)))
                .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("CAMPAIGN_NOT_FOUND"));
        mvc.perform(get("/api/security/campaigns/{id}/detections", foreign).with(tenant(TENANT_A)))
                .andExpect(status().isNotFound());
        mvc.perform(get("/api/security/overview")).andExpect(status().isUnauthorized());
    }

    private org.springframework.test.web.servlet.request.RequestPostProcessor tenant(UUID tenantId) {
        return jwt().jwt(builder -> builder.subject(UUID.randomUUID().toString())
                .claim("tenant_id", tenantId.toString()).claim("role", "SECURITY_ANALYST")
                .claim("session_id", UUID.randomUUID().toString()));
    }

    private void campaign(UUID id, UUID tenant, String status, int risk, String severity, Instant first, Instant last) {
        jdbc.update("""
                INSERT INTO security_campaign(campaign_id,tenant_id,attack_family,status,attack_stage,
                  first_detection_at,last_detection_at,anchor_detection_id,latest_detection_id,
                  latest_source_event_id,latest_feature_snapshot_id,detection_count,observed_patterns,
                  max_unique_failed_accounts,risk_score,severity,risk_factors,response_targets,revision,
                  created_at,updated_at,closed_at)
                VALUES (?,?,'CREDENTIAL_STUFFING',?,'CREDENTIAL_ATTACK',?,?,?,?,?, ?,2,
                  'CONCENTRATED,DISTRIBUTED',12,?,?,'CREDENTIAL_STUFFING_BASE,DISTRIBUTED_PATTERN,HIGH_ACCOUNT_SPREAD',
                  '192.0.2.10',2,?,?,?)
                """, id, tenant, status, Timestamp.from(first), Timestamp.from(last), detectionId(1), detectionId(2), UUID.randomUUID(),
                UUID.randomUUID(), risk, severity, Timestamp.from(first), Timestamp.from(last),
                "CLOSED".equals(status) ? Timestamp.from(last) : null);
    }

    private void detection(UUID campaign, UUID detection, Instant occurredAt, String variant) {
        String rule = "CREDENTIAL_STUFFING_" + variant + "_V1";
        jdbc.update("""
                INSERT INTO campaign_detection(detection_event_id,campaign_id,detection_variant,occurred_at,
                  processed_at,source_event_id,feature_snapshot_id,source_ip,matched_rules,reason_codes,evidence,
                  explanation_available)
                VALUES (?,?,?,?,?,?,?,'192.0.2.10',?,'HIGH_FAILURE_RATIO',CAST(? AS JSONB),TRUE)
                """, detection, campaign, variant, Timestamp.from(occurredAt), Timestamp.from(occurredAt.plusSeconds(1)), UUID.randomUUID(),
                UUID.randomUUID(), rule, "[{\"rule_id\":\"" + rule + "\",\"metric\":\"failure_rate_5m\",\"observed\":0.9,\"operator\":\">=\",\"threshold\":0.8}]");
    }

    private void response(UUID campaign, UUID tenant, int sequence, String result, Instant expiresAt) {
        UUID decisionId = UUID.nameUUIDFromBytes((campaign + ":decision:" + sequence).getBytes());
        UUID commandId = UUID.nameUUIDFromBytes((campaign + ":command:" + sequence).getBytes());
        jdbc.update("""
                INSERT INTO response_decision(source_campaign_event_id,campaign_id,campaign_revision,tenant_id,
                  risk_score,severity,attack_stage,decision_action,reason_codes,target_count,decided_at)
                VALUES (?,?,2,?,55,'HIGH','CREDENTIAL_ATTACK','TEMPORARY_RATE_LIMIT','HIGH_RISK_CREDENTIAL_ATTACK',1,?)
                """, decisionId, campaign, tenant, Timestamp.from(NOW.minusSeconds(20)));
        jdbc.update("""
                INSERT INTO response_command(command_id,campaign_id,campaign_revision,source_campaign_event_id,
                  tenant_id,action,target_type,target_value,scope,issued_at,expires_at)
                VALUES (?,?,2,?,?,'TEMPORARY_RATE_LIMIT','SOURCE_IP','192.0.2.10','AUTHENTICATION_LOGIN',?,?)
                """, commandId, campaign, decisionId, tenant,
                Timestamp.from(NOW.minusSeconds(19)), Timestamp.from(NOW.plusSeconds(300)));
        jdbc.update("""
                INSERT INTO response_command_outbox(event_id,command_id,topic,payload,status,created_at,attempt_count)
                VALUES (?,?, 'sentinel.response.commands',CAST(? AS JSONB),'PUBLISHED',?,1)
                """, commandId, commandId, "{\"limit\":5,\"window_seconds\":60,\"ttl_seconds\":300}",
                Timestamp.from(NOW.minusSeconds(19)));
        jdbc.update("""
                INSERT INTO response_result(event_id,command_id,result,effective_action,executed_at,expires_at,reason_code,payload)
                VALUES (?,?,?,'TEMPORARY_RATE_LIMIT',?,?, 'POLICY_APPLIED',CAST('{}' AS JSONB))
                """, commandId, commandId, result, Timestamp.from(NOW.minusSeconds(30L - sequence)), Timestamp.from(expiresAt));
    }

    private static UUID campaignId(int value) {
        return UUID.fromString("10000000-0000-0000-0000-" + String.format("%012d", value));
    }

    private static UUID detectionId(int value) {
        return UUID.fromString("20000000-0000-0000-0000-" + String.format("%012d", value));
    }

    @TestConfiguration
    static class FixedClockConfiguration {
        @Bean
        @Primary
        Clock fixedClock() {
            return Clock.fixed(NOW, ZoneOffset.UTC);
        }
    }
}
