package io.sentinelx.nexushr.session;

import io.sentinelx.nexushr.tenant.Tenant;
import io.sentinelx.nexushr.user.NexusUser;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "token_sessions")
public class TokenSession {
    @Id private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "tenant_id", nullable = false)
    private Tenant tenant;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private NexusUser user;

    @Column(name = "refresh_token_hash", nullable = false, unique = true, length = 64)
    private String refreshTokenHash;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private SessionStatus status;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "last_used_at")
    private Instant lastUsedAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @Column(name = "revocation_reason", length = 64)
    private String revocationReason;

    protected TokenSession() {}

    private TokenSession(UUID id, Tenant tenant, NexusUser user, String hash, Instant now, Instant expiresAt) {
        this.id = id;
        this.tenant = tenant;
        this.user = user;
        this.refreshTokenHash = hash;
        this.status = SessionStatus.ACTIVE;
        this.createdAt = now;
        this.expiresAt = expiresAt;
    }

    public static TokenSession create(Tenant tenant, NexusUser user, String hash, Instant now, Instant expiresAt) {
        return new TokenSession(UUID.randomUUID(), tenant, user, hash, now, expiresAt);
    }

    public void rotate(String newHash, Instant now) {
        requireActive(now);
        refreshTokenHash = newHash;
        lastUsedAt = now;
    }

    public void revoke(String reason, Instant now) {
        requireActive(now);
        status = SessionStatus.REVOKED;
        revokedAt = now;
        revocationReason = reason;
        lastUsedAt = now;
    }

    public void expire(Instant now) {
        if (status == SessionStatus.ACTIVE) {
            status = SessionStatus.EXPIRED;
            lastUsedAt = now;
        }
    }

    public void requireActive(Instant now) {
        if (status != SessionStatus.ACTIVE || !expiresAt.isAfter(now)) {
            throw new IllegalStateException("Session is not active");
        }
    }

    public UUID getId() { return id; }
    public Tenant getTenant() { return tenant; }
    public NexusUser getUser() { return user; }
    public String getRefreshTokenHash() { return refreshTokenHash; }
    public SessionStatus getStatus() { return status; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getLastUsedAt() { return lastUsedAt; }
    public Instant getRevokedAt() { return revokedAt; }
    public String getRevocationReason() { return revocationReason; }
}
