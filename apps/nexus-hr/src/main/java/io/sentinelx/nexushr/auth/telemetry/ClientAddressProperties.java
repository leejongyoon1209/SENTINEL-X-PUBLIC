package io.sentinelx.nexushr.auth.telemetry;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("nexus.client-address")
public record ClientAddressProperties(String trustedProxyCidrs) {
    public ClientAddressProperties {
        trustedProxyCidrs = trustedProxyCidrs == null ? "" : trustedProxyCidrs.trim();
    }
}
