package io.sentinelx.nexushr.auth.api;

public record ApiError(String code, String message, String requestId) {}
