package io.sentinelx.nexushr.auth.application;

import java.time.Instant;

public record TokenPair(
        String accessToken,
        Instant accessTokenExpiresAt,
        String refreshToken,
        Instant refreshTokenExpiresAt) {
    @Override
    public String toString() {
        return "TokenPair[accessToken=[REDACTED], accessTokenExpiresAt=" + accessTokenExpiresAt
                + ", refreshToken=[REDACTED], refreshTokenExpiresAt=" + refreshTokenExpiresAt + "]";
    }
}
