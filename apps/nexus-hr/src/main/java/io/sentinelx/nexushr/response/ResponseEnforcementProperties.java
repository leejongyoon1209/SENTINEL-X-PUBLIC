package io.sentinelx.nexushr.response;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.AssertTrue;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("nexus.response")
public record ResponseEnforcementProperties(
        boolean enforcementEnabled,
        @NotBlank String commandTopic,
        @NotBlank String resultTopic,
        @NotBlank String consumerGroup,
        @NotNull Duration publishTimeout,
        @NotNull Duration executionRecordTtl,
        boolean resultOutboxPublisherEnabled,
        @NotNull Duration resultOutboxPollInterval,
        @Min(1) int resultOutboxBatchSize) {
    @AssertTrue(message = "execution record TTL must exceed the maximum 15-minute enforcement TTL")
    public boolean isExecutionRecordTtlSafe() {
        return executionRecordTtl != null && executionRecordTtl.compareTo(Duration.ofMinutes(15)) > 0;
    }
}
