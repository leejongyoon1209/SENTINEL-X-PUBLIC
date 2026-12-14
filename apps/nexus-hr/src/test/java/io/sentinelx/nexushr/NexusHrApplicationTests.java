package io.sentinelx.nexushr;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class NexusHrApplicationTests {
    @Test
    void applicationEntryPointIsAvailable() {
        assertThat(NexusHrApplication.class).isNotNull();
    }
}
