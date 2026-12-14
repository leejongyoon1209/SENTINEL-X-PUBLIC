package io.sentinelx.nexushr.auth.security;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("nexus.auth")
public record TokenProperties(
        @NotBlank String issuer,
        @NotBlank String audience,
        @NotBlank String signingSecret,
        @NotNull Duration accessTokenTtl,
        @NotNull Duration refreshTokenTtl) {

    @AssertTrue(message = "JWT signing secret must contain at least 32 UTF-8 bytes")
    public boolean isSigningSecretStrongEnough() {
        return signingSecret != null && signingSecret.getBytes(StandardCharsets.UTF_8).length >= 32;
    }

    @AssertTrue(message = "Token TTL values must be positive")
    public boolean areTokenTtlsPositive() {
        return accessTokenTtl != null
                && refreshTokenTtl != null
                && !accessTokenTtl.isZero()
                && !accessTokenTtl.isNegative()
                && !refreshTokenTtl.isZero()
                && !refreshTokenTtl.isNegative();
    }
}
