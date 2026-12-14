package io.sentinelx.nexushr.event;

public enum FailureCategory {
    BAD_CREDENTIALS,
    ACCOUNT_NOT_ELIGIBLE,
    TENANT_NOT_ELIGIBLE,
    REQUEST_REJECTED,
    UNKNOWN;

    static FailureCategory from(AuthenticationFailureReason reason) {
        return switch (reason) {
            case INVALID_CREDENTIALS -> BAD_CREDENTIALS;
            case ACCOUNT_DISABLED, ACCOUNT_LOCKED -> ACCOUNT_NOT_ELIGIBLE;
            case TENANT_INACTIVE -> TENANT_NOT_ELIGIBLE;
        };
    }
}
