package io.sentinelx.nexushr.auth.api;

import io.sentinelx.nexushr.auth.application.TokenPair;
import java.time.Instant;

public record TokenResponse(
        String tokenType,
        String accessToken,
        Instant accessTokenExpiresAt,
        String refreshToken,
        Instant refreshTokenExpiresAt) {
    static TokenResponse from(TokenPair pair) {
        return new TokenResponse("Bearer", pair.accessToken(), pair.accessTokenExpiresAt(),
                pair.refreshToken(), pair.refreshTokenExpiresAt());
    }

    @Override
    public String toString() {
        return "TokenResponse[tokenType=Bearer, accessToken=[REDACTED], accessTokenExpiresAt="
                + accessTokenExpiresAt + ", refreshToken=[REDACTED], refreshTokenExpiresAt="
                + refreshTokenExpiresAt + "]";
    }
}
