package io.sentinelx.core.response;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("sentinel.response")
public record ResponseProperties(
        boolean policyEnabled,
        @Positive int maxTargets,
        List<String> protectedSources,
        @NotBlank String inputTopic,
        @NotBlank String outputTopic,
        @NotBlank String resultTopic,
        @NotBlank String consumerGroup,
        @NotBlank String resultConsumerGroup,
        @NotNull Duration publishTimeout,
        @Positive int outboxBatchSize,
        @Positive int temporaryMaxAttempts,
        @Positive int temporaryWindowSeconds,
        @Positive int temporaryTtlSeconds,
        @Positive int strictMaxAttempts,
        @Positive int strictWindowSeconds,
        @Positive int strictTtlSeconds) {
    public ResponseProperties { protectedSources = protectedSources == null ? List.of() : List.copyOf(protectedSources); }
}
