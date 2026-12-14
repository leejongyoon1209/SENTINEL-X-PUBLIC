package io.sentinelx.core.security;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.JwtDecoder;

class ConsoleJwtDecoderTests {
    private static final String SECRET = "unit-test-console-jwt-secret-at-least-32-bytes";
    private static final String ISSUER = "sentinel-x-nexus-hr";
    private static final String AUDIENCE = "sentinel-x-api";

    private final JwtDecoder decoder = new ConsoleSecurityConfiguration().consoleJwtDecoder(
            new ConsoleJwtProperties(ISSUER, AUDIENCE, SECRET));

    @Test
    void acceptsValidSignatureIssuerAudienceAndTenantClaims() throws Exception {
        assertThatCode(() -> decoder.decode(token(ISSUER, AUDIENCE, UUID.randomUUID().toString(), SECRET)))
                .doesNotThrowAnyException();
    }

    @Test
    void rejectsWrongIssuer() throws Exception {
        assertThatThrownBy(() -> decoder.decode(token("another-issuer", AUDIENCE, UUID.randomUUID().toString(), SECRET)))
                .hasMessageContaining("iss claim");
    }

    @Test
    void rejectsWrongAudienceOrMissingTenant() throws Exception {
        assertThatThrownBy(() -> decoder.decode(token(ISSUER, "another-audience", UUID.randomUUID().toString(), SECRET)))
                .hasMessageContaining("required console claims");
        assertThatThrownBy(() -> decoder.decode(token(ISSUER, AUDIENCE, null, SECRET)))
                .hasMessageContaining("required console claims");
    }

    @Test
    void rejectsInvalidSignature() throws Exception {
        assertThatThrownBy(() -> decoder.decode(token(ISSUER, AUDIENCE, UUID.randomUUID().toString(),
                "different-unit-test-secret-at-least-32-bytes")))
                .hasMessageContaining("signature");
    }

    private static String token(String issuer, String audience, String tenantId, String secret) throws Exception {
        Instant now = Instant.now();
        var claims = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .audience(List.of(audience))
                .subject(UUID.randomUUID().toString())
                .jwtID(UUID.randomUUID().toString())
                .issueTime(Date.from(now.minusSeconds(1)))
                .expirationTime(Date.from(now.plusSeconds(60)))
                .claim("tenant_id", tenantId)
                .claim("role", "SECURITY_ANALYST")
                .claim("session_id", UUID.randomUUID().toString())
                .build();
        var jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
        jwt.sign(new MACSigner(secret));
        return jwt.serialize();
    }
}
