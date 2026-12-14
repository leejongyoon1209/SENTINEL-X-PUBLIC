package io.sentinelx.nexushr.auth.telemetry;

import io.sentinelx.nexushr.auth.security.TokenProperties;
import io.sentinelx.nexushr.event.SecurityEventProperties;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.springframework.stereotype.Component;

@Component
public class AuthenticationSecretSeparation {
    public AuthenticationSecretSeparation(TokenProperties tokens, SecurityEventProperties events) {
        if (MessageDigest.isEqual(
                tokens.signingSecret().getBytes(StandardCharsets.UTF_8),
                events.correlationSecret().getBytes(StandardCharsets.UTF_8))) {
            throw new IllegalStateException("JWT signing and account correlation secrets must be distinct");
        }
    }
}
