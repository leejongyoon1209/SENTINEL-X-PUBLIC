package io.sentinelx.nexushr.event;

public enum AuthenticationFailureReason {
    INVALID_CREDENTIALS,
    ACCOUNT_DISABLED,
    ACCOUNT_LOCKED,
    TENANT_INACTIVE
}
