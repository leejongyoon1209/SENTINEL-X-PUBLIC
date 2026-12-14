package io.sentinelx.nexushr.auth.application;

public class SecurityPolicyRateLimitedException extends RuntimeException {
    private final int retryAfterSeconds;
    public SecurityPolicyRateLimitedException(int retryAfterSeconds){super("login rate limited by security policy");this.retryAfterSeconds=retryAfterSeconds;}
    public int retryAfterSeconds(){return retryAfterSeconds;}
}
