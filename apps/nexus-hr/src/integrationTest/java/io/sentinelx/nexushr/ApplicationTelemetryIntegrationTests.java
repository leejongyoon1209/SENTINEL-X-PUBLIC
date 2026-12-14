package io.sentinelx.nexushr;

import static org.assertj.core.api.Assertions.assertThat;

import io.sentinelx.nexushr.event.SecurityEventPublisher;
import io.sentinelx.nexushr.tenant.Tenant;
import io.sentinelx.nexushr.tenant.TenantRepository;
import io.sentinelx.nexushr.tenant.TenantStatus;
import io.sentinelx.nexushr.user.AccountStatus;
import io.sentinelx.nexushr.user.NexusUser;
import io.sentinelx.nexushr.user.NexusUserRepository;
import io.sentinelx.nexushr.user.UserRole;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.DriverManager;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.ObjectMapper;

@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"nexus.response.enforcement-enabled=false", "management.health.kafka.enabled=false",
                "management.health.redis.enabled=false", "management.endpoint.health.validate-group-membership=false"})
class ApplicationTelemetryIntegrationTests {
    private static final UUID RUN_ID = UUID.fromString("90000000-0000-4000-8000-000000000006");
    @Container static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:18")
            .withDatabaseName("nexus_hr").withUsername("sentinel_nexus").withPassword("test-password");

    @LocalServerPort int port;
    @Autowired TenantRepository tenants;
    @Autowired NexusUserRepository users;
    @Autowired PasswordEncoder passwords;
    @Autowired JwtEncoder jwtEncoder;
    @Autowired ObjectMapper mapper;
    @MockitoBean SecurityEventPublisher securityEventPublisher;

    private Tenant tenant;
    private NexusUser user;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("nexus.auth.signing-secret", () -> "integration-test-signing-secret-with-at-least-32-bytes");
        registry.add("nexus.security-events.correlation-secret", () -> "integration-test-correlation-secret-with-at-least-32-bytes");
        registry.add("nexus.telemetry-v2.enabled", () -> "true");
        registry.add("nexus.telemetry-v2.http-publication.enabled", () -> "true");
        registry.add("nexus.telemetry-v2.http-publication.collection-run-id", RUN_ID::toString);
        registry.add("nexus.telemetry-v2.application-publication.enabled", () -> "true");
        registry.add("nexus.telemetry-v2.application-publication.collection-run-id", RUN_ID::toString);
        for (int i = 0; i < 4; i++) {
            int value = i + 1;
            String domain = new String[] {"source", "actor", "account", "instance"}[i];
            registry.add("nexus.telemetry-v2." + domain + ".secret-base64", () -> key(value));
            registry.add("nexus.telemetry-v2." + domain + ".version", () -> domain + "-v2");
            registry.add("nexus.telemetry-v2." + domain + ".epoch", () -> "run-epoch-001");
        }
    }

    @BeforeEach
    void setUp() {
        users.deleteAll();
        tenants.deleteAll();
        tenant = tenants.save(Tenant.create("telemetry", "Telemetry", TenantStatus.ACTIVE));
        user = users.save(NexusUser.create(tenant, "professor@example.test", passwords.encode("unused"),
                UserRole.EMPLOYEE, AccountStatus.ACTIVE));
    }

    @Test
    void successfulAndNotFoundIdentityOperationsArePrivateDurableAndCorrelatedWithHttp() throws Exception {
        var success = get(token(tenant.getId(), user.getId(), UUID.randomUUID()));
        assertThat(success.statusCode()).isEqualTo(200);
        String requestId = success.headers().firstValue("X-Request-ID").orElseThrow();

        var missing = get(token(tenant.getId(), UUID.randomUUID(), UUID.randomUUID()));
        assertThat(missing.statusCode()).isEqualTo(401);

        try (var connection = DriverManager.getConnection(
                POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
                var statement = connection.prepareStatement(
                        "SELECT event_id,partition_key,payload,payload_sha256 FROM application_telemetry_outbox ORDER BY created_at,event_id");
                var rows = statement.executeQuery()) {
            int count = 0;
            boolean completed = false;
            boolean notFound = false;
            while (rows.next()) {
                count++;
                String eventId = rows.getObject(1).toString();
                String payload = rows.getString(3);
                var json = mapper.readTree(payload);
                assertThat(rows.getString(4)).hasSize(64);
                assertThat(eventId).isNotEqualTo(rows.getString(2));
                assertThat(json.at("/payload/action").asText()).isEqualTo("READ_CURRENT_IDENTITY");
                assertThat(json.at("/payload/resource_class").asText()).isEqualTo("IDENTITY_PROFILE");
                completed |= json.at("/payload/business_outcome").asText().equals("COMPLETED");
                notFound |= json.at("/payload/error_category").asText().equals("IDENTITY_NOT_FOUND");
                assertThat(payload).doesNotContain("professor@example.test", "unused", "Authorization", "Cookie");
            }
            assertThat(count).isEqualTo(2);
            assertThat(completed).isTrue();
            assertThat(notFound).isTrue();
        }

        try (var connection = DriverManager.getConnection(
                POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
                var statement = connection.prepareStatement("""
                        SELECT a.event_id,h.event_id
                        FROM application_telemetry_outbox a
                        JOIN http_telemetry_outbox h ON h.partition_key=a.partition_key
                        WHERE a.partition_key=?
                        """)) {
            statement.setString(1, requestId);
            try (var rows = statement.executeQuery()) {
                int correlated = 0;
                while (rows.next()) {
                    correlated++;
                    assertThat(rows.getObject(1)).isNotEqualTo(rows.getObject(2));
                }
                assertThat(correlated).isEqualTo(2);
            }
        }

        try (var connection = DriverManager.getConnection(
                POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
                var statement = connection.prepareStatement(
                        "SELECT count(*) FROM application_telemetry_lifecycle WHERE state='TERMINAL_COMPLETE'");
                var rows = statement.executeQuery()) {
            assertThat(rows.next()).isTrue();
            assertThat(rows.getInt(1)).isEqualTo(2);
        }
    }

    private HttpResponse<String> get(String accessToken) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/v1/auth/me"))
                .header("Authorization", "Bearer " + accessToken).GET().build();
        return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
    }

    private String token(UUID tenantId, UUID userId, UUID sessionId) {
        Instant now = Instant.now();
        var claims = JwtClaimsSet.builder().issuer("sentinel-x-nexus-hr")
                .audience(List.of("sentinel-x-api")).subject(userId.toString()).issuedAt(now)
                .expiresAt(now.plusSeconds(300)).id(UUID.randomUUID().toString())
                .claim("tenant_id", tenantId.toString()).claim("role", "EMPLOYEE")
                .claim("session_id", sessionId.toString()).build();
        return jwtEncoder.encode(JwtEncoderParameters.from(
                JwsHeader.with(MacAlgorithm.HS256).type("JWT").build(), claims)).getTokenValue();
    }

    private static String key(int value) {
        byte[] bytes = new byte[32];
        java.util.Arrays.fill(bytes, (byte) value);
        return Base64.getEncoder().encodeToString(bytes);
    }
}
