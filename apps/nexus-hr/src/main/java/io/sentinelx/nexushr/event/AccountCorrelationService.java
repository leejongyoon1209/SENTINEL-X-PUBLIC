package io.sentinelx.nexushr.event;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

@Component
public class AccountCorrelationService {
    private static final String ALGORITHM = "HmacSHA256";
    private final byte[] secret;

    public AccountCorrelationService(SecurityEventProperties properties) {
        this.secret = properties.correlationSecret().getBytes(StandardCharsets.UTF_8);
    }

    public String correlate(String normalizedIdentifier) {
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(new SecretKeySpec(secret, ALGORITHM));
            return HexFormat.of().formatHex(mac.doFinal(normalizedIdentifier.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("HMAC-SHA-256 is unavailable", exception);
        }
    }
}
