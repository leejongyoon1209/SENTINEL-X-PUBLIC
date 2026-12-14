package io.sentinelx.nexushr.response;

import java.time.Instant;

public record EnforcementResult(String result, String effectiveAction, Instant executedAt, Instant expiresAt, String reasonCode) {}
