package io.sentinelx.nexushr.event;

import static org.assertj.core.api.Assertions.assertThat;

import io.sentinelx.nexushr.user.NexusUser;
import org.junit.jupiter.api.Test;

class AccountCorrelationServiceTests {
    private static final String SECRET_A = "test-only-correlation-secret-A-with-32-bytes";
    private static final String SECRET_B = "test-only-correlation-secret-B-with-32-bytes";

    @Test
    void normalizedEquivalentIdentifiersProduceTheSameOpaqueKey() {
        var service = service(SECRET_A);

        String first = service.correlate(NexusUser.normalizeEmail("Synthetic.User@example.test"));
        String second = service.correlate(NexusUser.normalizeEmail("  synthetic.user@EXAMPLE.TEST "));

        assertThat(first).isEqualTo(second).matches("^[a-f0-9]{64}$");
        assertThat(first).doesNotContain("synthetic.user", "example.test");
    }

    @Test
    void identifierOrSecretChangesProduceDifferentKeys() {
        String first = service(SECRET_A).correlate("synthetic-user-001@example.test");

        assertThat(service(SECRET_A).correlate("synthetic-user-002@example.test")).isNotEqualTo(first);
        assertThat(service(SECRET_B).correlate("synthetic-user-001@example.test")).isNotEqualTo(first);
    }

    private AccountCorrelationService service(String secret) {
        return new AccountCorrelationService(
                new SecurityEventProperties("sentinel.app.security", "test", secret, "v1"));
    }
}
