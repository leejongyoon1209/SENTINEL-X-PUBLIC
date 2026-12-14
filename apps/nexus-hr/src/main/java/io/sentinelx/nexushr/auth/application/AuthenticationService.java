package io.sentinelx.nexushr.auth.application;

import io.sentinelx.nexushr.auth.security.JwtTokenService;
import io.sentinelx.nexushr.auth.security.RefreshTokenService;
import io.sentinelx.nexushr.auth.security.TokenProperties;
import io.sentinelx.nexushr.auth.telemetry.v2.AuthenticationTelemetryEnricher;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContext;
import io.sentinelx.nexushr.auth.telemetry.v2.RequestTelemetryContextHolder;
import io.sentinelx.nexushr.auth.telemetry.v2.application.ApplicationTelemetryEmitter;
import io.sentinelx.nexushr.auth.telemetry.v2.publication.AuthTelemetryEmitter;
import io.sentinelx.nexushr.auth.telemetry.v2.publication.AuthTelemetryObservation;
import io.sentinelx.nexushr.event.AuthenticationFailureReason;
import io.sentinelx.nexushr.event.SecurityEventFactory;
import io.sentinelx.nexushr.event.TransactionalSecurityEventEmitter;
import io.sentinelx.nexushr.session.SessionStatus;
import io.sentinelx.nexushr.response.RedisResponseEnforcement;
import io.sentinelx.nexushr.session.TokenSession;
import io.sentinelx.nexushr.session.TokenSessionRepository;
import io.sentinelx.nexushr.tenant.Tenant;
import io.sentinelx.nexushr.tenant.TenantRepository;
import io.sentinelx.nexushr.tenant.TenantStatus;
import io.sentinelx.nexushr.user.AccountStatus;
import io.sentinelx.nexushr.user.NexusUser;
import io.sentinelx.nexushr.user.NexusUserRepository;
import java.time.Clock;
import java.util.UUID;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthenticationService {
    private final TenantRepository tenants;
    private final NexusUserRepository users;
    private final TokenSessionRepository sessions;
    private final PasswordEncoder passwordEncoder;
    private final RefreshTokenService refreshTokens;
    private final JwtTokenService accessTokens;
    private final TokenProperties tokenProperties;
    private final SecurityEventFactory events;
    private final TransactionalSecurityEventEmitter emitter;
    private final Clock clock;
    private final RedisResponseEnforcement responseEnforcement;
    private final AuthenticationTelemetryEnricher telemetryEnricher;
    private final AuthTelemetryEmitter v2Telemetry;
    private final ApplicationTelemetryEmitter applicationTelemetry;
    private final String dummyPasswordHash;

    public AuthenticationService(
            TenantRepository tenants,
            NexusUserRepository users,
            TokenSessionRepository sessions,
            PasswordEncoder passwordEncoder,
            RefreshTokenService refreshTokens,
            JwtTokenService accessTokens,
            TokenProperties tokenProperties,
            SecurityEventFactory events,
            TransactionalSecurityEventEmitter emitter,
            Clock clock,
            RedisResponseEnforcement responseEnforcement,
            AuthenticationTelemetryEnricher telemetryEnricher,
            AuthTelemetryEmitter v2Telemetry,
            ApplicationTelemetryEmitter applicationTelemetry) {
        this.tenants = tenants;
        this.users = users;
        this.sessions = sessions;
        this.passwordEncoder = passwordEncoder;
        this.refreshTokens = refreshTokens;
        this.accessTokens = accessTokens;
        this.tokenProperties = tokenProperties;
        this.events = events;
        this.emitter = emitter;
        this.clock = clock;
        this.responseEnforcement = responseEnforcement;
        this.telemetryEnricher = telemetryEnricher;
        this.v2Telemetry = v2Telemetry;
        this.applicationTelemetry = applicationTelemetry;
        this.dummyPasswordHash = passwordEncoder.encode("sentinel-x-dummy-credential");
    }

    @Transactional
    public TokenPair login(
            String tenantKey,
            String email,
            String password,
            String requestId,
            String sourceIp,
            RequestTelemetryContext telemetryContext) {
        io.sentinelx.nexushr.auth.telemetry.v2.evidence.IngressEvidence.authReached(telemetryContext);
        String normalizedTenant = Tenant.normalizeKey(tenantKey);
        String normalizedEmail = NexusUser.normalizeEmail(email);
        Tenant tenant = tenants.findByTenantKey(normalizedTenant).orElse(null);
        telemetryEnricher.attemptedAccount(telemetryContext, tenant == null ? null : tenant.getId(), normalizedEmail);
        emitter.immediately(events.authenticationAttempt(id(tenant), normalizedEmail, sourceIp, requestId));
        v2Telemetry.independently(telemetryContext, AuthTelemetryObservation.attempt());
        if (tenant != null) {
            var rateLimit = responseEnforcement.check(tenant.getId(), sourceIp);
            if (!rateLimit.allowed()) {
                emitter.immediately(events.authenticationPolicyRejection(id(tenant), normalizedEmail, sourceIp, requestId));
                v2Telemetry.independently(telemetryContext,
                        AuthTelemetryObservation.failure("REQUEST_REJECTED"));
                throw new SecurityPolicyRateLimitedException(rateLimit.retryAfterSeconds());
            }
        }
        NexusUser user = tenant == null
                ? null
                : users.findByTenantIdAndNormalizedEmail(tenant.getId(), normalizedEmail).orElse(null);

        boolean passwordMatches = passwordEncoder.matches(password, user == null ? dummyPasswordHash : user.getPasswordHash());
        if (tenant == null || user == null || !passwordMatches) {
            reject(tenant, user, normalizedEmail, sourceIp, requestId, telemetryContext,
                    AuthenticationFailureReason.INVALID_CREDENTIALS,
                    tenant == null ? "UNKNOWN" : "BAD_CREDENTIALS");
        }
        if (tenant.getStatus() != TenantStatus.ACTIVE) {
            reject(tenant, user, normalizedEmail, sourceIp, requestId, telemetryContext,
                    AuthenticationFailureReason.TENANT_INACTIVE, "TENANT_NOT_ELIGIBLE");
        }
        if (user.getAccountStatus() == AccountStatus.DISABLED) {
            reject(tenant, user, normalizedEmail, sourceIp, requestId, telemetryContext,
                    AuthenticationFailureReason.ACCOUNT_DISABLED, "ACCOUNT_NOT_ELIGIBLE");
        }
        if (user.getAccountStatus() == AccountStatus.LOCKED) {
            reject(tenant, user, normalizedEmail, sourceIp, requestId, telemetryContext,
                    AuthenticationFailureReason.ACCOUNT_LOCKED, "ACCOUNT_NOT_ELIGIBLE");
        }

        var now = clock.instant();
        String rawRefreshToken = refreshTokens.generate();
        var session = sessions.save(TokenSession.create(
                tenant, user, refreshTokens.hash(rawRefreshToken), now, now.plus(tokenProperties.refreshTokenTtl())));
        var accessToken = accessTokens.issue(session);
        telemetryEnricher.verifiedActor(telemetryContext, tenant.getId(), user.getId(), session.getId());
        v2Telemetry.atomically(telemetryContext,
                AuthTelemetryObservation.success("AUTHENTICATION_SUCCESS", "PASSWORD", user.getRole().name()));
        v2Telemetry.atomically(telemetryContext,
                AuthTelemetryObservation.success("SESSION_CREATED", "PASSWORD", user.getRole().name()));
        v2Telemetry.atomically(telemetryContext,
                AuthTelemetryObservation.success("TOKEN_ISSUED", "PASSWORD", user.getRole().name()));

        emitter.afterCommit(events.authenticationSuccess(
                id(tenant), id(user), id(session), normalizedEmail, sourceIp, requestId, user.getRole().name()));
        emitter.afterCommit(events.sessionCreated(id(tenant), id(user), id(session), requestId));
        emitter.afterCommit(events.tokenIssued(
                id(tenant), id(user), id(session), requestId, accessToken.expiresAt(), session.getExpiresAt()));
        return new TokenPair(accessToken.value(), accessToken.expiresAt(), rawRefreshToken, session.getExpiresAt());
    }

    @Transactional(noRollbackFor = InvalidSessionTokenException.class)
    public TokenPair refresh(String rawRefreshToken, String requestId, RequestTelemetryContext telemetryContext) {
        var now = clock.instant();
        var session = sessions.findByRefreshTokenHashForUpdate(refreshTokens.hash(rawRefreshToken))
                .orElseThrow(InvalidSessionTokenException::new);
        if (session.getStatus() != SessionStatus.ACTIVE || !session.getExpiresAt().isAfter(now)) {
            session.expire(now);
            throw new InvalidSessionTokenException();
        }
        if (session.getTenant().getStatus() != TenantStatus.ACTIVE
                || session.getUser().getAccountStatus() != AccountStatus.ACTIVE) {
            session.revoke("IDENTITY_INACTIVE", now);
            throw new InvalidSessionTokenException();
        }

        String rotatedRefreshToken = refreshTokens.generate();
        session.rotate(refreshTokens.hash(rotatedRefreshToken), now);
        var accessToken = accessTokens.issue(session);
        telemetryEnricher.verifiedActor(
                telemetryContext, session.getTenant().getId(), session.getUser().getId(), session.getId());
        v2Telemetry.atomically(telemetryContext, AuthTelemetryObservation.success(
                "TOKEN_REFRESHED", "REFRESH_TOKEN", session.getUser().getRole().name()));
        emitter.afterCommit(events.tokenRefreshed(
                id(session.getTenant()), id(session.getUser()), id(session), requestId));
        return new TokenPair(accessToken.value(), accessToken.expiresAt(), rotatedRefreshToken, session.getExpiresAt());
    }

    @Transactional(noRollbackFor = InvalidSessionTokenException.class)
    public void logout(String rawRefreshToken, String requestId, RequestTelemetryContext telemetryContext) {
        var now = clock.instant();
        var session = sessions.findByRefreshTokenHashForUpdate(refreshTokens.hash(rawRefreshToken))
                .orElseThrow(InvalidSessionTokenException::new);
        try {
            session.revoke("LOGOUT", now);
        } catch (IllegalStateException exception) {
            throw new InvalidSessionTokenException();
        }
        telemetryEnricher.verifiedActor(
                telemetryContext, session.getTenant().getId(), session.getUser().getId(), session.getId());
        v2Telemetry.atomically(telemetryContext, AuthTelemetryObservation.success(
                "TOKEN_REVOKED", "REFRESH_TOKEN", session.getUser().getRole().name()));
        emitter.afterCommit(events.tokenRevoked(
                id(session.getTenant()), id(session.getUser()), id(session), requestId, "LOGOUT"));
    }

    @Transactional(readOnly = true)
    public CurrentIdentity currentIdentity(Jwt jwt) {
        var operation=applicationTelemetry.currentIdentity();
        try {
            UUID tenantId;
            UUID userId;
            UUID sessionId;
            try {
                tenantId=parseUuid(jwt.getClaimAsString("tenant_id"));
                userId=parseUuid(jwt.getSubject());
                sessionId=parseUuid(jwt.getClaimAsString("session_id"));
            } catch (AuthenticationRejectedException exception) {
                operation.claimsInvalid();
                throw exception;
            }
            var found=users.findByTenantIdAndId(tenantId,userId);
            if(found.isEmpty()){
                operation.notFound();
                throw new AuthenticationRejectedException();
            }
            var user=found.orElseThrow();
            if(user.getTenant().getStatus()!=TenantStatus.ACTIVE||user.getAccountStatus()!=AccountStatus.ACTIVE){
                operation.policyDenied();
                throw new AuthenticationRejectedException();
            }
            RequestTelemetryContextHolder.current().ifPresent(context -> telemetryEnricher.verifiedActor(
                    context,user.getTenant().getId(),user.getId(),sessionId));
            var result=new CurrentIdentity(user.getId(),user.getTenant().getId(),user.getNormalizedEmail(),user.getRole());
            operation.completed();
            return result;
        } catch (RuntimeException exception) {
            operation.applicationError();
            throw exception;
        }
    }

    private void reject(
            Tenant tenant,
            NexusUser user,
            String normalizedEmail,
            String sourceIp,
            String requestId,
            RequestTelemetryContext telemetryContext,
            AuthenticationFailureReason reason,
            String v2FailureCategory) {
        emitter.immediately(events.authenticationFailure(
                id(tenant), id(user), normalizedEmail, sourceIp, requestId, reason));
        v2Telemetry.independently(telemetryContext, AuthTelemetryObservation.failure(v2FailureCategory));
        throw new AuthenticationRejectedException();
    }

    private UUID parseUuid(String value) {
        try {
            return UUID.fromString(value);
        } catch (RuntimeException exception) {
            throw new AuthenticationRejectedException();
        }
    }

    private String id(Tenant tenant) { return tenant == null ? null : tenant.getId().toString(); }
    private String id(NexusUser user) { return user == null ? null : user.getId().toString(); }
    private String id(TokenSession session) { return session.getId().toString(); }
}
