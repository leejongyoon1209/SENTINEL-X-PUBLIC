CREATE TABLE response_execution_result (
    event_id UUID PRIMARY KEY,
    command_id UUID NOT NULL UNIQUE,
    campaign_id UUID NOT NULL,
    campaign_revision BIGINT NOT NULL CHECK (campaign_revision > 0),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    action VARCHAR(32) NOT NULL CHECK (action IN ('TEMPORARY_RATE_LIMIT','STRICT_RATE_LIMIT')),
    target_type VARCHAR(32) NOT NULL CHECK (target_type = 'SOURCE_IP'),
    target_value VARCHAR(45) NOT NULL,
    scope VARCHAR(64) NOT NULL CHECK (scope = 'AUTHENTICATION_LOGIN'),
    result VARCHAR(16) NOT NULL CHECK (result IN ('APPLIED','NOOP','FAILED')),
    effective_action VARCHAR(32) NOT NULL,
    executed_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NULL,
    reason_code VARCHAR(64) NOT NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE response_result_outbox (
    event_id UUID PRIMARY KEY REFERENCES response_execution_result(event_id),
    aggregate_type VARCHAR(64) NOT NULL CHECK (aggregate_type = 'RESPONSE_COMMAND'),
    aggregate_id UUID NOT NULL UNIQUE,
    topic VARCHAR(255) NOT NULL CHECK (topic <> ''),
    payload JSONB NOT NULL,
    status VARCHAR(16) NOT NULL CHECK (status IN ('PENDING','PUBLISHED')),
    created_at TIMESTAMPTZ NOT NULL,
    published_at TIMESTAMPTZ NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_attempt_at TIMESTAMPTZ NULL,
    CONSTRAINT ck_response_result_outbox_publication_time CHECK (
        (status = 'PENDING' AND published_at IS NULL)
        OR (status = 'PUBLISHED' AND published_at IS NOT NULL)
    )
);

CREATE INDEX ix_response_result_outbox_pending
    ON response_result_outbox (status, created_at, aggregate_id);
