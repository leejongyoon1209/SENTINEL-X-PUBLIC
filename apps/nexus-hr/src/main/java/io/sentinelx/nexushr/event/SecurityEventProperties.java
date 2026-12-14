package io.sentinelx.nexushr.event;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("nexus.security-events")
public record SecurityEventProperties(
        @NotBlank String topic,
        @NotBlank String environment,
        @NotBlank @Size(min = 32) String correlationSecret,
        @NotBlank @Pattern(regexp = "v[1-9][0-9]*") String correlationKeyVersion) {}
