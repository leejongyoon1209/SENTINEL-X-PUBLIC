package io.sentinelx.nexushr.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("nexus.dev-seed")
public record DevSeedProperties(boolean enabled, String tenantKey, String email, String password) {}
