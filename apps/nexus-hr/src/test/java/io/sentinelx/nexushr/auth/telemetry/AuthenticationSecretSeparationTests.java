package io.sentinelx.nexushr.auth.telemetry;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sentinelx.nexushr.auth.security.TokenProperties;
import io.sentinelx.nexushr.event.SecurityEventProperties;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class AuthenticationSecretSeparationTests {
    @Test
    void acceptsDistinctJwtAndCorrelationSecrets() {
        assertThatCode(() -> new AuthenticationSecretSeparation(tokens("jwt-test-secret-distinct-and-at-least-32-bytes"),
                events("correlation-test-secret-distinct-and-at-least-32-bytes")))
                .doesNotThrowAnyException();
    }

    @Test
    void rejectsSharedJwtAndCorrelationSecretWithoutExposingIt() {
        String shared = "shared-test-secret-that-is-at-least-32-bytes";
        assertThatThrownBy(() -> new AuthenticationSecretSeparation(tokens(shared), events(shared)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("JWT signing and account correlation secrets must be distinct")
                .hasMessageNotContaining(shared);
    }

    private TokenProperties tokens(String secret) {
        return new TokenProperties("test-issuer", "test-audience", secret, Duration.ofMinutes(10), Duration.ofDays(7));
    }

    private SecurityEventProperties events(String secret) {
        return new SecurityEventProperties("sentinel.app.security", "test", secret, "v1");
    }
}
