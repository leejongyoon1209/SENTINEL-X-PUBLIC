package io.sentinelx.nexushr.auth.telemetry.v2.resource;

import static org.assertj.core.api.Assertions.assertThat;

import io.sentinelx.nexushr.auth.telemetry.v2.database.DatabaseTelemetrySuppression;
import io.sentinelx.nexushr.event.SecurityEventPublisher;
import java.sql.DriverManager;
import java.util.Base64;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.ObjectMapper;

@Testcontainers
@SpringBootTest(properties = {"nexus.response.enforcement-enabled=false",
        "management.health.kafka.enabled=false", "management.health.redis.enabled=false",
        "management.endpoint.health.validate-group-membership=false"})
class SystemResourceTelemetryIntegrationTests {
    private static final UUID RUN = UUID.fromString("90000000-0000-4000-8000-000000000008");
    @Container static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:18")
            .withDatabaseName("nexus_hr").withUsername("sentinel_nexus").withPassword("test-password");
    @Autowired SystemResourceSampler sampler;
    @Autowired JdbcTemplate jdbc;
    @Autowired ObjectMapper mapper;
    @MockitoBean SecurityEventPublisher securityEvents;

    @DynamicPropertySource static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("nexus.auth.signing-secret", () -> "integration-test-signing-secret-with-at-least-32-bytes");
        registry.add("nexus.security-events.correlation-secret", () -> "integration-test-correlation-secret-with-at-least-32-bytes");
        registry.add("nexus.telemetry-v2.enabled", () -> "true");
        registry.add("nexus.telemetry-v2.database-publication.enabled", () -> "true");
        registry.add("nexus.telemetry-v2.database-publication.collection-run-id", RUN::toString);
        registry.add("nexus.telemetry-v2.system-resource-publication.enabled", () -> "true");
        registry.add("nexus.telemetry-v2.system-resource-publication.collection-run-id", RUN::toString);
        registry.add("nexus.telemetry-v2.system-resource-publication.sample-interval", () -> "PT30S");
        registry.add("nexus.telemetry-v2.system-resource-publication.instance-scope",
                () -> "RAW_HOSTNAME_SENTINEL");
        for (int i = 0; i < 4; i++) {
            int value = i + 1;
            String domain = new String[]{"source", "actor", "account", "instance"}[i];
            registry.add("nexus.telemetry-v2." + domain + ".secret-base64", () -> key(value));
            registry.add("nexus.telemetry-v2." + domain + ".version", () -> domain + "-v2");
            registry.add("nexus.telemetry-v2." + domain + ".epoch", () -> "run-epoch-001");
        }
    }

    @BeforeEach void clean() {
        try (var ignored = DatabaseTelemetrySuppression.open()) {
            jdbc.update("DELETE FROM system_resource_telemetry_outbox");
            jdbc.update("DELETE FROM database_telemetry_outbox");
        }
    }

    @Test void actualJvmProviderCreatesSchemaBoundedDurableSampleWithoutDatabaseRecursion() throws Exception {
        sampler.ready(); sampler.sample();
        String payload = singlePayload();
        var json = mapper.readTree(payload);
        assertThat(json.path("telemetry_source").asText()).isEqualTo("SYSTEM_RESOURCE");
        assertThat(json.path("availability").asText()).isIn("OBSERVED", "FAILED_COLLECTION");
        assertThat(json.at("/payload/sample_end").asText()).isEqualTo(json.path("event_time").asText());
        assertThat(json.at("/payload/metrics/heap_used_bytes").isIntegralNumber()).isTrue();
        assertThat(json.at("/payload/metrics/heap_capacity_bytes").asLong()).isPositive();
        assertThat(json.at("/payload/metric_availability/memory").asText()).isEqualTo("OBSERVED");
        assertThat(json.at("/correlation/request_id").isNull()).isTrue();
        assertThat(json.at("/correlation/actor_id").isNull()).isTrue();
        assertThat(json.at("/correlation/instance_id").asText()).hasSize(64);
        assertThat(payload).doesNotContain("RAW_HOSTNAME_SENTINEL", "test-password", "Authorization", "Cookie");
        assertThat(databasePayloadCount()).isZero();

        jdbc.queryForObject("SELECT count(*) FROM tenants", Integer.class);
        assertThat(databasePayloadCount()).isPositive();
    }

    private String singlePayload() throws Exception {
        try (var connection = DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
             var statement = connection.prepareStatement("SELECT payload FROM system_resource_telemetry_outbox WHERE payload IS NOT NULL ORDER BY created_at DESC LIMIT 1");
             var rows = statement.executeQuery()) {
            assertThat(rows.next()).isTrue(); return rows.getString(1);
        }
    }
    private int databasePayloadCount() throws Exception {
        try (var connection = DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
             var statement = connection.prepareStatement("SELECT count(*) FROM database_telemetry_outbox WHERE payload IS NOT NULL");
             var rows = statement.executeQuery()) { rows.next(); return rows.getInt(1); }
    }
    private static String key(int value) {
        byte[] bytes = new byte[32]; java.util.Arrays.fill(bytes, (byte) value);
        return Base64.getEncoder().encodeToString(bytes);
    }
}
