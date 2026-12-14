package io.sentinelx.nexushr.auth.telemetry.v2;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("nexus.telemetry-v2")
public record TelemetryV2Properties(
        boolean enabled,
        String environment,
        String sourceBoundaryId,
        String serviceId,
        DomainKey source,
        DomainKey actor,
        DomainKey account,
        DomainKey instance) {

    public TelemetryV2Properties {
        environment = normalized(environment, "local");
        sourceBoundaryId = normalized(sourceBoundaryId, "nexus-hr-app-ingress");
        serviceId = normalized(serviceId, "nexus-hr");
        source = source == null ? DomainKey.empty() : source;
        actor = actor == null ? DomainKey.empty() : actor;
        account = account == null ? DomainKey.empty() : account;
        instance = instance == null ? DomainKey.empty() : instance;
    }

    private static String normalized(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value.trim();
    }

    public record DomainKey(String secretBase64, String version, String epoch) {
        public DomainKey {
            secretBase64 = secretBase64 == null ? "" : secretBase64.trim();
            version = version == null ? "" : version.trim();
            epoch = epoch == null ? "" : epoch.trim();
        }

        static DomainKey empty() {
            return new DomainKey("", "", "");
        }

        @Override
        public String toString() {
            return "DomainKey[secretBase64=<redacted>, version=" + version + ", epoch=" + epoch + "]";
        }
    }
}
