package io.sentinelx.nexushr.tenant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

@Entity
@Table(name = "tenants")
public class Tenant {
    @Id private UUID id;

    @Column(name = "tenant_key", nullable = false, unique = true, length = 64)
    private String tenantKey;

    @Column(nullable = false, length = 200)
    private String name;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private TenantStatus status;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected Tenant() {}

    private Tenant(UUID id, String tenantKey, String name, TenantStatus status) {
        this.id = id;
        this.tenantKey = normalizeKey(tenantKey);
        this.name = name.trim();
        this.status = status;
    }

    public static Tenant create(String tenantKey, String name, TenantStatus status) {
        return new Tenant(UUID.randomUUID(), tenantKey, name, status);
    }

    public static String normalizeKey(String value) {
        return value.trim().toLowerCase(Locale.ROOT);
    }

    @PrePersist
    void created() {
        var now = Instant.now();
        createdAt = now;
        updatedAt = now;
    }

    @PreUpdate
    void updated() {
        updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public String getTenantKey() { return tenantKey; }
    public String getName() { return name; }
    public TenantStatus getStatus() { return status; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
