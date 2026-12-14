package io.sentinelx.nexushr.auth.security;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class RefreshTokenServiceTests {
    private final RefreshTokenService service = new RefreshTokenService();

    @Test
    void generatedTokensAreHighEntropyAndOnlyDeterministicHashesMatch() {
        String first = service.generate();
        String second = service.generate();

        assertThat(first).hasSizeGreaterThanOrEqualTo(43).isNotEqualTo(second);
        assertThat(service.hash(first)).hasSize(64).isEqualTo(service.hash(first)).isNotEqualTo(first);
        assertThat(service.hash(second)).isNotEqualTo(service.hash(first));
    }
}
