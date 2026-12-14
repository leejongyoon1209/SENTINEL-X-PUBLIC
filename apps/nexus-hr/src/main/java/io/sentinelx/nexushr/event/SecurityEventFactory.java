package io.sentinelx.nexushr.event;

import java.time.Clock;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

@Component
public class SecurityEventFactory {
    private static final String SCHEMA_NAME = "nexus.authentication.application-event";
    private static final String LOGIN_METHOD = "POST";
    private static final String LOGIN_ROUTE = "/api/v1/auth/login";
    private final SecurityEventProperties properties;
    private final AccountCorrelationService accountCorrelation;
    private final Clock clock;

    public SecurityEventFactory(
            SecurityEventProperties properties, AccountCorrelationService accountCorrelation, Clock clock) {
        this.properties = properties;
        this.accountCorrelation = accountCorrelation;
        this.clock = clock;
    }

    public SecurityApplicationEvent authenticationAttempt(
            String tenantId, String normalizedEmail, String sourceIp, String requestId) {
        return create(AuthenticationEventType.AUTHENTICATION_ATTEMPT, tenantId, null, null, requestId,
                loginTelemetry(normalizedEmail, sourceIp, null, null));
    }

    public SecurityApplicationEvent authenticationFailure(
            String tenantId,
            String userId,
            String normalizedEmail,
            String sourceIp,
            String requestId,
            AuthenticationFailureReason reason) {
        return create(AuthenticationEventType.AUTHENTICATION_FAILURE, tenantId, userId, null, requestId,
                loginTelemetry(normalizedEmail, sourceIp, AuthenticationResult.FAILURE, FailureCategory.from(reason)));
    }

    public SecurityApplicationEvent authenticationPolicyRejection(
            String tenantId, String normalizedEmail, String sourceIp, String requestId) {
        return create(AuthenticationEventType.AUTHENTICATION_FAILURE, tenantId, null, null, requestId,
                loginTelemetry(normalizedEmail, sourceIp, AuthenticationResult.FAILURE, FailureCategory.REQUEST_REJECTED));
    }

    public SecurityApplicationEvent authenticationSuccess(
            String tenantId,
            String userId,
            String sessionId,
            String normalizedEmail,
            String sourceIp,
            String requestId,
            String role) {
        Map<String, Object> payload = loginTelemetry(normalizedEmail, sourceIp, AuthenticationResult.SUCCESS, null);
        payload.put("role", role);
        return create(AuthenticationEventType.AUTHENTICATION_SUCCESS, tenantId, userId, sessionId, requestId,
                payload);
    }

    public SecurityApplicationEvent sessionCreated(String tenantId, String userId, String sessionId, String requestId) {
        return create(AuthenticationEventType.SESSION_CREATED, tenantId, userId, sessionId, requestId, Map.of());
    }

    public SecurityApplicationEvent tokenIssued(
            String tenantId, String userId, String sessionId, String requestId, Instant accessExpiry, Instant refreshExpiry) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("token_types", java.util.List.of("ACCESS", "REFRESH"));
        payload.put("access_expires_at", accessExpiry.toString());
        payload.put("refresh_expires_at", refreshExpiry.toString());
        return create(AuthenticationEventType.TOKEN_ISSUED, tenantId, userId, sessionId, requestId, payload);
    }

    public SecurityApplicationEvent tokenRefreshed(String tenantId, String userId, String sessionId, String requestId) {
        return create(AuthenticationEventType.TOKEN_REFRESHED, tenantId, userId, sessionId, requestId,
                Map.of("rotation", "REFRESH_TOKEN_ROTATED"));
    }

    public SecurityApplicationEvent tokenRevoked(
            String tenantId, String userId, String sessionId, String requestId, String reason) {
        return create(AuthenticationEventType.TOKEN_REVOKED, tenantId, userId, sessionId, requestId,
                Map.of("reason", reason));
    }

    private SecurityApplicationEvent create(
            AuthenticationEventType type,
            String tenantId,
            String userId,
            String sessionId,
            String requestId,
            Map<String, Object> payload) {
        Instant now = clock.instant();
        return new SecurityApplicationEvent(
                UUID.randomUUID().toString(), type.name(), SCHEMA_NAME, 2, now, now, requestId, null,
                sessionId, userId, tenantId, null, null, "nexus-hr", properties.environment(),
                Collections.unmodifiableMap(new LinkedHashMap<>(payload)));
    }

    private Map<String, Object> loginTelemetry(
            String normalizedEmail,
            String sourceIp,
            AuthenticationResult result,
            FailureCategory failureCategory) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("account_correlation_key_version", properties.correlationKeyVersion());
        payload.put("account_correlation_key", accountCorrelation.correlate(normalizedEmail));
        payload.put("source_ip", sourceIp);
        payload.put("authentication_result", result == null ? null : result.name());
        payload.put("failure_category", failureCategory == null ? null : failureCategory.name());
        payload.put("http_method", LOGIN_METHOD);
        payload.put("http_route", LOGIN_ROUTE);
        return payload;
    }
}
