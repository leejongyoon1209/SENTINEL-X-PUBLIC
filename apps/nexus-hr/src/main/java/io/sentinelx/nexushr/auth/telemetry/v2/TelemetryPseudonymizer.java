package io.sentinelx.nexushr.auth.telemetry.v2;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

@Component
public final class TelemetryPseudonymizer {
    private static final String CONTRACT_DOMAIN = "sentinel-x-pseudonym-v2";
    private final PseudonymKeyProvider keys;
    private final TelemetryV2Properties properties;
    private final ObjectMapper mapper;

    TelemetryPseudonymizer(
            PseudonymKeyProvider keys, TelemetryV2Properties properties, ObjectMapper mapper) {
        this.keys = keys;
        this.properties = properties;
        this.mapper = mapper;
    }

    public boolean enabled() {
        return keys.enabled();
    }

    public Optional<PseudonymIdentifier> source(String canonicalAddress) {
        if (canonicalAddress == null || canonicalAddress.isBlank() || !enabled()) return Optional.empty();
        return Optional.of(pseudonymize(PseudonymDomain.SOURCE,
                List.of(properties.environment(), properties.sourceBoundaryId(), canonicalAddress)));
    }

    public Optional<PseudonymIdentifier> account(UUID tenantId, String normalizedIdentifier) {
        if (normalizedIdentifier == null || normalizedIdentifier.isBlank() || !enabled()) return Optional.empty();
        return Optional.of(pseudonymize(PseudonymDomain.ACCOUNT,
                java.util.Arrays.asList(tenantId == null ? null : tenantId.toString(), normalizedIdentifier)));
    }

    public Optional<PseudonymIdentifier> actor(UUID tenantId, String actorType, UUID actorId) {
        if (tenantId == null || actorType == null || actorType.isBlank() || actorId == null || !enabled()) {
            return Optional.empty();
        }
        return Optional.of(pseudonymize(PseudonymDomain.ACTOR,
                List.of(tenantId.toString(), actorType, actorId.toString())));
    }

    public Optional<PseudonymIdentifier> instance(String logicalInstanceScope) {
        if (logicalInstanceScope == null || logicalInstanceScope.isBlank() || !enabled()) return Optional.empty();
        return Optional.of(pseudonymize(PseudonymDomain.INSTANCE,
                List.of(properties.environment(), properties.serviceId(), logicalInstanceScope)));
    }

    PseudonymIdentifier pseudonymize(PseudonymDomain domain, List<String> scope) {
        PseudonymKeyProvider.PseudonymKey key = keys.key(domain);
        try {
            java.util.ArrayList<Object> material = new java.util.ArrayList<>();
            material.add(CONTRACT_DOMAIN);
            material.add(domain.name());
            material.add(key.version());
            material.add(key.epoch());
            material.addAll(scope);
            byte[] canonical = mapper.writeValueAsBytes(material);
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key.bytes(), "HmacSHA256"));
            return new PseudonymIdentifier(domain, HexFormat.of().formatHex(mac.doFinal(canonical)),
                    key.version(), key.epoch());
        } catch (Exception exception) {
            throw new IllegalStateException("Dataset v2 pseudonymization failed", exception);
        }
    }
}
