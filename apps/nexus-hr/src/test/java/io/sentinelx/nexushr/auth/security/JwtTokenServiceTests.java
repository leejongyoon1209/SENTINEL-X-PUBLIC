package io.sentinelx.nexushr.auth.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.sentinelx.nexushr.session.TokenSession;
import io.sentinelx.nexushr.tenant.Tenant;
import io.sentinelx.nexushr.tenant.TenantStatus;
import io.sentinelx.nexushr.user.AccountStatus;
import io.sentinelx.nexushr.user.NexusUser;
import io.sentinelx.nexushr.user.UserRole;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.Jwt;

class JwtTokenServiceTests {
    private static final String SECRET = "test-only-jwt-signing-secret-with-at-least-32-bytes";
    private static final Instant NOW = Instant.now();

    @Test
    void validJwtContainsRequiredTrustedContext() {
        var fixture = fixture(Duration.ofMinutes(10));
        var issued = fixture.service().issue(fixture.session());
        var jwt = fixture.decoder().decode(issued.value());

        assertThat(jwt.getSubject()).isEqualTo(fixture.session().getUser().getId().toString());
        assertThat(jwt.getClaimAsString("tenant_id")).isEqualTo(fixture.session().getTenant().getId().toString());
        assertThat(jwt.getClaimAsString("session_id")).isEqualTo(fixture.session().getId().toString());
        assertThat(jwt.getClaimAsString("role")).isEqualTo("EMPLOYEE");
        assertThat(jwt.getId()).isNotBlank();
    }

    @Test
    void expiredMalformedAndTamperedTokensAreRejected() throws Exception {
        var expired = fixture(Duration.ofMinutes(10), SECRET, NOW.minus(Duration.ofHours(1)));
        String expiredToken = expired.service().issue(expired.session()).value();
        assertThatThrownBy(() -> expired.decoder().decode(expiredToken)).isInstanceOf(JwtException.class);
        assertThatThrownBy(() -> expired.decoder().decode("not-a-jwt")).isInstanceOf(JwtException.class);

        var valid = fixture(Duration.ofMinutes(10));
        String token = valid.service().issue(valid.session()).value();
        assertThat(valid.decoder().decode(token)).isNotNull();

        String[] segments = token.split("\\.", -1);
        assertThat(segments).hasSize(3);
        byte[] originalPayload = Base64.getUrlDecoder().decode(segments[1]);
        ObjectMapper objectMapper = new ObjectMapper();
        ObjectNode modifiedPayload = (ObjectNode) objectMapper.readTree(originalPayload);
        modifiedPayload.put("role", "ADMIN");
        byte[] modifiedPayloadBytes = objectMapper.writeValueAsBytes(modifiedPayload);
        assertThat(modifiedPayloadBytes).isNotEqualTo(originalPayload);
        assertThat(objectMapper.readTree(modifiedPayloadBytes).isObject()).isTrue();

        String tamperedPayload = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(modifiedPayloadBytes);
        String tampered = String.join(".", segments[0], tamperedPayload, segments[2]);
        assertThat(tampered.split("\\.", -1)[2]).isEqualTo(segments[2]);
        assertThatThrownBy(() -> valid.decoder().decode(tampered)).isInstanceOf(JwtException.class);
    }

    @Test
    void tokenSignedWithAnotherSecretIsRejected() {
        var valid = fixture(Duration.ofMinutes(10));
        var other = fixture(Duration.ofMinutes(10), "another-test-signing-secret-with-at-least-32-bytes");
        String token = other.service().issue(other.session()).value();
        assertThatThrownBy(() -> valid.decoder().decode(token)).isInstanceOf(JwtException.class);
    }

    @Test
    void requiredSecurityContextClaimsAndAudienceAreValidated() {
        Jwt missingClaims = Jwt.withTokenValue("test")
                .header("alg", "HS256")
                .subject("20000000-0000-0000-0000-000000000001")
                .issuedAt(NOW)
                .expiresAt(NOW.plusSeconds(600))
                .claim("aud", java.util.List.of("sentinel-x-api"))
                .build();
        Jwt wrongAudience = Jwt.withTokenValue("test")
                .header("alg", "HS256")
                .subject("20000000-0000-0000-0000-000000000001")
                .issuedAt(NOW)
                .expiresAt(NOW.plusSeconds(600))
                .claim("jti", "jti")
                .claim("tenant_id", "40000000-0000-0000-0000-000000000001")
                .claim("role", "EMPLOYEE")
                .claim("session_id", "30000000-0000-0000-0000-000000000001")
                .claim("aud", java.util.List.of("wrong-audience"))
                .build();

        var validator = new RequiredJwtClaimsValidator("sentinel-x-api");
        assertThat(validator.validate(missingClaims).hasErrors()).isTrue();
        assertThat(validator.validate(wrongAudience).hasErrors()).isTrue();
    }

    private Fixture fixture(Duration accessTtl) { return fixture(accessTtl, SECRET); }

    private Fixture fixture(Duration accessTtl, String secret) { return fixture(accessTtl, secret, NOW); }

    private Fixture fixture(Duration accessTtl, String secret, Instant issuedAt) {
        var properties = new TokenProperties("sentinel-x-test", "sentinel-x-api", secret, accessTtl, Duration.ofDays(7));
        var configuration = new SecurityConfiguration();
        var key = configuration.jwtSecretKey(properties);
        var encoder = configuration.jwtEncoder(key);
        var decoder = configuration.jwtDecoder(key, properties);
        Clock clock = Clock.fixed(issuedAt, ZoneOffset.UTC);
        var tenant = Tenant.create("acme", "ACME", TenantStatus.ACTIVE);
        var user = NexusUser.create(tenant, "alice@example.test",
                new BCryptPasswordEncoder(4).encode("password"), UserRole.EMPLOYEE, AccountStatus.ACTIVE);
        var session = TokenSession.create(tenant, user, "a".repeat(64), issuedAt, issuedAt.plus(Duration.ofDays(7)));
        return new Fixture(new JwtTokenService(encoder, properties, clock), decoder, session);
    }

    private record Fixture(JwtTokenService service, org.springframework.security.oauth2.jwt.JwtDecoder decoder, TokenSession session) {}
}
