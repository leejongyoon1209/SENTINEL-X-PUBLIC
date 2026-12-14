package io.sentinelx.nexushr.auth.security;

import static org.assertj.core.api.Assertions.assertThat;

import io.sentinelx.nexushr.auth.api.LoginRequest;
import io.sentinelx.nexushr.auth.api.RefreshRequest;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

class PasswordSecurityTests {
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);

    @Test
    void passwordIsSaltedEncodedAndVerified() {
        String raw = "synthetic-test-password";
        String first = encoder.encode(raw);
        String second = encoder.encode(raw);

        assertThat(first).doesNotContain(raw).isNotEqualTo(second);
        assertThat(encoder.matches(raw, first)).isTrue();
        assertThat(encoder.matches("wrong-password", first)).isFalse();
    }

    @Test
    void credentialDtosRedactSecretsFromToString() {
        String password = "never-print-this-password";
        String refresh = "never-print-this-refresh-token";

        assertThat(new LoginRequest("acme", "alice@example.test", password).toString())
                .doesNotContain(password)
                .contains("[REDACTED]");
        assertThat(new RefreshRequest(refresh).toString()).doesNotContain(refresh).contains("[REDACTED]");
    }
}
