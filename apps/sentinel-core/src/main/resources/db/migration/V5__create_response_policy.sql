CREATE TABLE response_decision (
    source_campaign_event_id UUID PRIMARY KEY,
    campaign_id UUID NOT NULL,
    campaign_revision BIGINT NOT NULL CHECK (campaign_revision > 0),
    tenant_id UUID NOT NULL,
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    severity VARCHAR(16) NOT NULL,
    attack_stage VARCHAR(64) NOT NULL,
    decision_action VARCHAR(32) NOT NULL CHECK (decision_action IN ('ALERT_ONLY','TEMPORARY_RATE_LIMIT','STRICT_RATE_LIMIT')),
    reason_codes VARCHAR(512) NOT NULL,
    target_count INTEGER NOT NULL CHECK (target_count >= 0),
    decided_at TIMESTAMPTZ NOT NULL,
    UNIQUE (campaign_id, campaign_revision)
);

CREATE TABLE response_command (
    command_id UUID PRIMARY KEY,
    campaign_id UUID NOT NULL,
    campaign_revision BIGINT NOT NULL,
    source_campaign_event_id UUID NOT NULL REFERENCES response_decision(source_campaign_event_id),
    tenant_id UUID NOT NULL,
    action VARCHAR(32) NOT NULL CHECK (action IN ('TEMPORARY_RATE_LIMIT','STRICT_RATE_LIMIT')),
    target_type VARCHAR(32) NOT NULL CHECK (target_type='SOURCE_IP'),
    target_value VARCHAR(45) NOT NULL,
    scope VARCHAR(64) NOT NULL CHECK (scope='AUTHENTICATION_LOGIN'),
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    UNIQUE (campaign_id, campaign_revision, action, target_type, target_value, scope)
);

CREATE TABLE response_command_outbox (
    event_id UUID PRIMARY KEY,
    command_id UUID NOT NULL UNIQUE REFERENCES response_command(command_id),
    topic VARCHAR(255) NOT NULL,
    payload JSONB NOT NULL,
    status VARCHAR(16) NOT NULL CHECK (status IN ('PENDING','PUBLISHED')),
    created_at TIMESTAMPTZ NOT NULL,
    published_at TIMESTAMPTZ NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_attempt_at TIMESTAMPTZ NULL
);
CREATE INDEX ix_response_command_outbox_pending ON response_command_outbox(status,created_at);

CREATE TABLE response_result (
    event_id UUID PRIMARY KEY,
    command_id UUID NOT NULL REFERENCES response_command(command_id),
    result VARCHAR(16) NOT NULL CHECK (result IN ('APPLIED','NOOP','FAILED')),
    effective_action VARCHAR(32) NOT NULL,
    executed_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NULL,
    reason_code VARCHAR(64) NOT NULL,
    payload JSONB NOT NULL
);
