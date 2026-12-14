package io.sentinelx.nexushr;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.atLeast;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;

import io.sentinelx.nexushr.event.SecurityApplicationEvent;
import io.sentinelx.nexushr.event.SecurityEventPublisher;
import io.sentinelx.nexushr.auth.security.RefreshTokenService;
import io.sentinelx.nexushr.session.TokenSession;
import io.sentinelx.nexushr.session.SessionStatus;
import io.sentinelx.nexushr.session.TokenSessionRepository;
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
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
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
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "nexus.response.enforcement-enabled=false")
@ExtendWith(OutputCaptureExtension.class)
class AuthenticationIntegrationTests {
    private static final String PASSWORD_A = "synthetic-A-password";
    private static final String PASSWORD_B = "synthetic-B-password";

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:18")
            .withDatabaseName("nexus_hr")
            .withUsername("sentinel_nexus")
            .withPassword("test-password");

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("nexus.auth.signing-secret", () -> "integration-test-signing-secret-with-at-least-32-bytes");
        registry.add("nexus.security-events.environment", () -> "test");
        registry.add("nexus.security-events.correlation-secret",
                () -> "integration-test-correlation-secret-with-at-least-32-bytes");
    }

    @LocalServerPort int port;
    @Autowired TenantRepository tenants;
    @Autowired NexusUserRepository users;
    @Autowired TokenSessionRepository sessions;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired RefreshTokenService refreshTokenService;
    @Autowired JwtEncoder jwtEncoder;
    @Autowired ObjectMapper objectMapper;
    @MockitoBean SecurityEventPublisher eventPublisher;

    private Tenant acme;
    private Tenant globex;
    private NexusUser aliceAcme;

    @BeforeEach
    void setUp() {
        reset(eventPublisher);
        sessions.deleteAll();
        users.deleteAll();
        tenants.deleteAll();

        acme = tenants.save(Tenant.create("acme", "ACME", TenantStatus.ACTIVE));
        globex = tenants.save(Tenant.create("globex", "Globex", TenantStatus.ACTIVE));
        Tenant suspended = tenants.save(Tenant.create("suspended", "Suspended", TenantStatus.SUSPENDED));
        aliceAcme = users.save(NexusUser.create(acme, "alice@example.test", passwordEncoder.encode(PASSWORD_A),
                UserRole.EMPLOYEE, AccountStatus.ACTIVE));
        users.save(NexusUser.create(globex, "alice@example.test", passwordEncoder.encode(PASSWORD_B),
                UserRole.MANAGER, AccountStatus.ACTIVE));
        users.save(NexusUser.create(acme, "disabled@example.test", passwordEncoder.encode(PASSWORD_A),
                UserRole.EMPLOYEE, AccountStatus.DISABLED));
        users.save(NexusUser.create(acme, "locked@example.test", passwordEncoder.encode(PASSWORD_A),
                UserRole.EMPLOYEE, AccountStatus.LOCKED));
        users.save(NexusUser.create(suspended, "alice@example.test", passwordEncoder.encode(PASSWORD_A),
                UserRole.EMPLOYEE, AccountStatus.ACTIVE));
    }

    @Test
    void loginPersistsOnlyRefreshHashAndMeUsesTokenTenantContext() throws Exception {
        var login = login("acme", "ALICE@example.test", PASSWORD_A, "req-login");
        assertThat(login.statusCode()).isEqualTo(200);
        JsonNode tokens = json(login);
        String accessToken = tokens.get("accessToken").asText();
        String refreshToken = tokens.get("refreshToken").asText();
        assertThat(accessToken).isNotBlank();
        assertThat(refreshToken).isNotBlank();

        var persisted = sessions.findAll();
        assertThat(persisted).hasSize(1);
        assertThat(persisted.getFirst().getRefreshTokenHash())
                .hasSize(64)
                .isNotEqualTo(refreshToken);

        var me = get("/api/v1/auth/me", accessToken, "globex");
        assertThat(me.statusCode()).isEqualTo(200);
        assertThat(json(me).get("tenantId").asText()).isEqualTo(acme.getId().toString());
        assertThat(json(me).get("userId").asText()).isEqualTo(aliceAcme.getId().toString());

        assertThat(get("/api/v1/auth/me", null, null).statusCode()).isEqualTo(401);
        assertThat(get("/api/v1/auth/me", "not-a-jwt", null).statusCode()).isEqualTo(401);
    }

    @Test
    void allCredentialAndAccountFailuresUseSamePublicResponse() throws Exception {
        List<HttpResponse<String>> responses = List.of(
                login("acme", "alice@example.test", "wrong", "req-1"),
                login("acme", "unknown@example.test", PASSWORD_A, "req-2"),
                login("unknown", "alice@example.test", PASSWORD_A, "req-3"),
                login("acme", "disabled@example.test", PASSWORD_A, "req-4"),
                login("acme", "locked@example.test", PASSWORD_A, "req-5"),
                login("suspended", "alice@example.test", PASSWORD_A, "req-6"),
                login("globex", "alice@example.test", PASSWORD_A, "req-7"));

        for (var response : responses) {
            assertThat(response.statusCode()).isEqualTo(401);
            assertThat(json(response).get("code").asText()).isEqualTo("INVALID_CREDENTIALS");
            assertThat(json(response).get("message").asText()).isEqualTo("Invalid credentials");
            assertThat(response.body()).doesNotContain("unknown", "disabled", "locked", "suspended");
        }
        assertThat(users.findByTenantIdAndNormalizedEmail(acme.getId(), "alice@example.test"))
                .hasValueSatisfying(user -> assertThat(user.getId()).isEqualTo(aliceAcme.getId()));
        assertThat(users.findByTenantIdAndNormalizedEmail(globex.getId(), "disabled@example.test")).isEmpty();
    }

    @Test
    void refreshRotatesAtomicallyAndLogoutRevokesSession() throws Exception {
        JsonNode login = json(login("acme", "alice@example.test", PASSWORD_A, "req-login"));
        String token1 = login.get("refreshToken").asText();
        var originalSession = sessions.findAll().getFirst();
        String originalHash = originalSession.getRefreshTokenHash();

        var refreshedResponse = post("/api/v1/auth/refresh", "{\"refreshToken\":\"" + token1 + "\"}", "req-refresh");
        assertThat(refreshedResponse.statusCode()).isEqualTo(200);
        String token2 = json(refreshedResponse).get("refreshToken").asText();
        assertThat(token2).isNotEqualTo(token1);
        var rotatedSession = sessions.findById(originalSession.getId()).orElseThrow();
        assertThat(rotatedSession.getRefreshTokenHash()).isNotEqualTo(originalHash).isNotEqualTo(token2);
        assertThat(rotatedSession.getLastUsedAt()).isNotNull();

        assertThat(post("/api/v1/auth/refresh", "{\"refreshToken\":\"" + token1 + "\"}", "req-reuse").statusCode())
                .isEqualTo(401);
        var secondRefresh = post("/api/v1/auth/refresh", "{\"refreshToken\":\"" + token2 + "\"}", "req-refresh-2");
        assertThat(secondRefresh.statusCode()).isEqualTo(200);
        String token3 = json(secondRefresh).get("refreshToken").asText();

        assertThat(post("/api/v1/auth/logout", "{\"refreshToken\":\"" + token3 + "\"}", "req-logout").statusCode())
                .isEqualTo(204);
        assertThat(sessions.findById(originalSession.getId()).orElseThrow().getStatus()).isEqualTo(SessionStatus.REVOKED);
        assertThat(post("/api/v1/auth/refresh", "{\"refreshToken\":\"" + token3 + "\"}", "req-after-logout").statusCode())
                .isEqualTo(401);
    }

    @Test
    void expiredAccessAndRefreshTokensAreRejected() throws Exception {
        Instant now = Instant.now();
        var claims = JwtClaimsSet.builder()
                .issuer("sentinel-x-nexus-hr")
                .audience(List.of("sentinel-x-api"))
                .subject(aliceAcme.getId().toString())
                .issuedAt(now.minusSeconds(300))
                .expiresAt(now.minusSeconds(120))
                .id(UUID.randomUUID().toString())
                .claim("tenant_id", acme.getId().toString())
                .claim("role", "EMPLOYEE")
                .claim("session_id", UUID.randomUUID().toString())
                .build();
        String expiredAccess = jwtEncoder.encode(JwtEncoderParameters.from(
                        JwsHeader.with(MacAlgorithm.HS256).type("JWT").build(), claims))
                .getTokenValue();
        assertThat(get("/api/v1/auth/me", expiredAccess, null).statusCode()).isEqualTo(401);

        String rawExpiredRefresh = refreshTokenService.generate();
        var expired = sessions.save(TokenSession.create(
                acme,
                aliceAcme,
                refreshTokenService.hash(rawExpiredRefresh),
                Instant.now().minusSeconds(7200),
                Instant.now().minusSeconds(3600)));
        assertThat(post("/api/v1/auth/refresh", "{\"refreshToken\":\"" + rawExpiredRefresh + "\"}", "req-expired-refresh")
                        .statusCode())
                .isEqualTo(401);
        assertThat(sessions.findById(expired.getId()).orElseThrow().getStatus()).isEqualTo(SessionStatus.EXPIRED);
    }

    @Test
    void allSevenEventsAreProducedAndSerializedWithoutSensitiveData() throws Exception {
        String password = PASSWORD_A;
        JsonNode login = json(login("acme", "alice@example.test", password, "req-events"));
        String access = login.get("accessToken").asText();
        String refresh1 = login.get("refreshToken").asText();
        JsonNode refresh = json(post("/api/v1/auth/refresh", "{\"refreshToken\":\"" + refresh1 + "\"}", "req-refresh"));
        String refresh2 = refresh.get("refreshToken").asText();
        post("/api/v1/auth/logout", "{\"refreshToken\":\"" + refresh2 + "\"}", "req-logout");
        login("acme", "alice@example.test", "wrong-password", "req-failure");

        var captor = ArgumentCaptor.forClass(SecurityApplicationEvent.class);
        verify(eventPublisher, atLeast(7)).publish(captor.capture());
        Set<String> types = new HashSet<>();
        for (var event : captor.getAllValues()) {
            types.add(event.eventType());
            String serialized = objectMapper.writeValueAsString(event);
            assertThat(serialized)
                    .doesNotContain("alice@example.test", password, refresh1, refresh2, access,
                            "integration-test-signing-secret-with-at-least-32-bytes",
                            "integration-test-correlation-secret-with-at-least-32-bytes")
                    .contains("\"schema_version\":2")
                    .contains("\"request_id\"");
            if (event.eventType().startsWith("AUTHENTICATION_")) {
                assertThat(event.payload())
                        .containsKeys("account_correlation_key", "account_correlation_key_version", "source_ip",
                                "authentication_result", "failure_category", "http_method", "http_route");
            }
        }
        assertThat(types).containsExactlyInAnyOrder(
                "AUTHENTICATION_ATTEMPT", "AUTHENTICATION_SUCCESS", "AUTHENTICATION_FAILURE",
                "SESSION_CREATED", "TOKEN_ISSUED", "TOKEN_REFRESHED", "TOKEN_REVOKED");
    }

    @Test
    void publisherFailureDoesNotUndoAuthenticationOrLeakCredentials(CapturedOutput output) throws Exception {
        doThrow(new IllegalStateException("synthetic-publication-failure"))
                .when(eventPublisher).publish(any(SecurityApplicationEvent.class));

        var response = login("acme", "alice@example.test", PASSWORD_A, "req-publisher-down");

        assertThat(response.statusCode()).isEqualTo(200);
        JsonNode tokens = json(response);
        String accessToken = tokens.get("accessToken").asText();
        String refreshToken = tokens.get("refreshToken").asText();
        var persisted = sessions.findAll();
        assertThat(persisted).hasSize(1);
        assertThat(persisted.getFirst().getStatus()).isEqualTo(SessionStatus.ACTIVE);
        assertThat(persisted.getFirst().getRefreshTokenHash()).isNotEqualTo(refreshToken);

        assertThat(output.getAll())
                .contains("Security event publication failed eventId=")
                .contains("eventType=AUTHENTICATION_ATTEMPT")
                .contains("eventType=AUTHENTICATION_SUCCESS")
                .contains("failureType=IllegalStateException")
                .doesNotContain(PASSWORD_A, aliceAcme.getPasswordHash(), accessToken, refreshToken,
                        "integration-test-signing-secret-with-at-least-32-bytes",
                        "integration-test-correlation-secret-with-at-least-32-bytes");
    }

    @Test
    void untrustedDirectClientCannotSpoofTelemetrySourceAddress() throws Exception {
        String body = objectMapper.writeValueAsString(java.util.Map.of(
                "tenant", "acme", "email", "alice@example.test", "password", PASSWORD_A));
        var request = HttpRequest.newBuilder(uri("/api/v1/auth/login"))
                .header("Content-Type", "application/json")
                .header("X-Request-ID", "req-spoofed-forwarding")
                .header("X-Forwarded-For", "203.0.113.250, 198.51.100.250")
                .header("X-Real-IP", "203.0.113.249")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();

        var response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(200);
        var captor = ArgumentCaptor.forClass(SecurityApplicationEvent.class);
        verify(eventPublisher, atLeast(1)).publish(captor.capture());
        var attempt = captor.getAllValues().stream()
                .filter(event -> event.eventType().equals("AUTHENTICATION_ATTEMPT"))
                .findFirst()
                .orElseThrow();
        assertThat(attempt.payload().get("source_ip"))
                .isEqualTo("127.0.0.1")
                .isNotEqualTo("203.0.113.250")
                .isNotEqualTo("203.0.113.249");
    }

    private HttpResponse<String> login(String tenant, String email, String password, String requestId) throws Exception {
        String body = objectMapper.writeValueAsString(java.util.Map.of("tenant", tenant, "email", email, "password", password));
        return post("/api/v1/auth/login", body, requestId);
    }

    private HttpResponse<String> post(String path, String body, String requestId) throws Exception {
        var request = HttpRequest.newBuilder(uri(path))
                .header("Content-Type", "application/json")
                .header("X-Request-ID", requestId)
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> get(String path, String token, String suppliedTenant) throws Exception {
        var builder = HttpRequest.newBuilder(uri(path)).GET();
        if (token != null) builder.header("Authorization", "Bearer " + token);
        if (suppliedTenant != null) builder.header("X-Tenant-ID", suppliedTenant);
        return HttpClient.newHttpClient().send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private URI uri(String path) { return URI.create("http://127.0.0.1:" + port + path); }
    private JsonNode json(HttpResponse<String> response) { return objectMapper.readTree(response.body()); }
}
