package io.sentinelx.nexushr.auth.application;

public class InvalidSessionTokenException extends RuntimeException {
    public InvalidSessionTokenException() {
        super("Invalid refresh token");
    }
}
