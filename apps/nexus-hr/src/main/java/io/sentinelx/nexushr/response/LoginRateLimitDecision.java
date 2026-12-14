package io.sentinelx.nexushr.response;

public record LoginRateLimitDecision(boolean allowed, int retryAfterSeconds) {
    public static LoginRateLimitDecision allow() { return new LoginRateLimitDecision(true, 0); }
}
