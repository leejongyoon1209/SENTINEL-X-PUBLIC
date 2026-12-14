CREATE TABLE tenants (
    id UUID PRIMARY KEY,
    tenant_key VARCHAR(64) NOT NULL,
    name VARCHAR(200) NOT NULL,
    status VARCHAR(20) NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED')),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_tenants_tenant_key UNIQUE (tenant_key)
);

CREATE TABLE nexus_users (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    normalized_email VARCHAR(320) NOT NULL,
    password_hash VARCHAR(512) NOT NULL,
    role VARCHAR(32) NOT NULL CHECK (role IN ('EMPLOYEE', 'MANAGER', 'HR_ADMIN', 'SYSTEM_ADMIN')),
    account_status VARCHAR(20) NOT NULL CHECK (account_status IN ('ACTIVE', 'DISABLED', 'LOCKED')),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_nexus_users_tenant_email UNIQUE (tenant_id, normalized_email)
);

CREATE INDEX idx_nexus_users_tenant_id ON nexus_users(tenant_id);

CREATE TABLE token_sessions (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    user_id UUID NOT NULL REFERENCES nexus_users(id),
    refresh_token_hash VARCHAR(64) NOT NULL,
    status VARCHAR(20) NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED')),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revocation_reason VARCHAR(64),
    CONSTRAINT uq_token_sessions_refresh_hash UNIQUE (refresh_token_hash),
    CONSTRAINT ck_token_sessions_revocation CHECK (
        (status = 'REVOKED' AND revoked_at IS NOT NULL AND revocation_reason IS NOT NULL)
        OR status <> 'REVOKED'
    )
);

CREATE INDEX idx_token_sessions_tenant_user ON token_sessions(tenant_id, user_id);
CREATE INDEX idx_token_sessions_expires_at ON token_sessions(expires_at);
