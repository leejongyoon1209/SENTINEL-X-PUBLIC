package io.sentinelx.core.security;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import java.nio.charset.StandardCharsets;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("sentinel.console.jwt")
public record ConsoleJwtProperties(
        @NotBlank String issuer,
        @NotBlank String audience,
        @NotBlank String signingSecret) {
    @AssertTrue(message = "console JWT signing secret must contain at least 32 UTF-8 bytes")
    public boolean isSigningSecretStrongEnough() {
        return signingSecret != null && signingSecret.getBytes(StandardCharsets.UTF_8).length >= 32;
    }
}
