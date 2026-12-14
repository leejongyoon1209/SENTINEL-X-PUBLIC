package io.sentinelx.nexushr.auth.application;

public class AuthenticationRejectedException extends RuntimeException {
    public AuthenticationRejectedException() {
        super("Invalid credentials");
    }
}
