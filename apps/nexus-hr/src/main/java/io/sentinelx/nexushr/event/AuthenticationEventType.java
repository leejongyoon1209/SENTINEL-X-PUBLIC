package io.sentinelx.nexushr.event;

public enum AuthenticationEventType {
    AUTHENTICATION_ATTEMPT,
    AUTHENTICATION_SUCCESS,
    AUTHENTICATION_FAILURE,
    SESSION_CREATED,
    TOKEN_ISSUED,
    TOKEN_REFRESHED,
    TOKEN_REVOKED
}
