package io.sentinelx.core.campaign;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Positive;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("sentinel.campaign")
public record CampaignProperties(
        @NotBlank String inputTopic,
        @NotBlank String outputTopic,
        @NotBlank String consumerGroup,
        @NotBlank @Pattern(regexp = "local|test|lab|staging|production") String environment,
        @NotNull Duration inactivityTimeout,
        @NotNull Duration publishTimeout,
        @Positive int outboxBatchSize) {}
