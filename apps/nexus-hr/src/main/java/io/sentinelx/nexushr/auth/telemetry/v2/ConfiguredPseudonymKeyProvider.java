package io.sentinelx.nexushr.auth.telemetry.v2;

import io.sentinelx.nexushr.auth.security.TokenProperties;
import io.sentinelx.nexushr.event.SecurityEventProperties;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumMap;
import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

@Component
final class ConfiguredPseudonymKeyProvider implements PseudonymKeyProvider {
    private static final Pattern METADATA = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
    private final boolean enabled;
    private final Map<PseudonymDomain, PseudonymKey> keys;

    ConfiguredPseudonymKeyProvider(
            TelemetryV2Properties properties,
            TokenProperties tokenProperties,
            SecurityEventProperties securityEventProperties) {
        enabled = properties.enabled();
        if (!enabled) {
            keys = Map.of();
            return;
        }
        EnumMap<PseudonymDomain, PseudonymKey> configured = new EnumMap<>(PseudonymDomain.class);
        configured.put(PseudonymDomain.SOURCE, decode(properties.source()));
        configured.put(PseudonymDomain.ACTOR, decode(properties.actor()));
        configured.put(PseudonymDomain.ACCOUNT, decode(properties.account()));
        configured.put(PseudonymDomain.INSTANCE, decode(properties.instance()));
        PseudonymDomain[] domains = PseudonymDomain.values();
        for (int left = 0; left < domains.length; left++) {
            for (int right = left + 1; right < domains.length; right++) {
                if (Arrays.equals(configured.get(domains[left]).bytes(), configured.get(domains[right]).bytes())) {
                    throw new IllegalStateException("Dataset v2 pseudonym domains require distinct key material");
                }
            }
            byte[] bytes = configured.get(domains[left]).bytes();
            if (Arrays.equals(bytes, tokenProperties.signingSecret().getBytes(StandardCharsets.UTF_8))
                    || Arrays.equals(bytes,
                            securityEventProperties.correlationSecret().getBytes(StandardCharsets.UTF_8))) {
                throw new IllegalStateException(
                        "Dataset v2 pseudonym keys must be distinct from legacy authentication keys");
            }
        }
        keys = Map.copyOf(configured);
    }

    @Override
    public boolean enabled() {
        return enabled;
    }

    @Override
    public PseudonymKey key(PseudonymDomain domain) {
        PseudonymKey key = keys.get(domain);
        if (key == null) throw new IllegalStateException("Dataset v2 pseudonymization is unavailable");
        return key;
    }

    private static PseudonymKey decode(TelemetryV2Properties.DomainKey configured) {
        if (!METADATA.matcher(configured.version()).matches() || !METADATA.matcher(configured.epoch()).matches()) {
            throw new IllegalStateException("Dataset v2 pseudonym key metadata is missing or malformed");
        }
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(configured.secretBase64());
        } catch (IllegalArgumentException exception) {
            throw new IllegalStateException("Dataset v2 pseudonym key is not valid Base64", exception);
        }
        if (bytes.length < 32) throw new IllegalStateException("Dataset v2 pseudonym key must contain at least 32 bytes");
        return new PseudonymKey(bytes, configured.version(), configured.epoch());
    }
}
