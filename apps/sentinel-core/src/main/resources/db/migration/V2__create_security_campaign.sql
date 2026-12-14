CREATE TABLE security_campaign (
    campaign_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    attack_family VARCHAR(64) NOT NULL CHECK (attack_family = 'CREDENTIAL_STUFFING'),
    status VARCHAR(32) NOT NULL CHECK (status IN ('ACTIVE', 'ESCALATED', 'CLOSED')),
    attack_stage VARCHAR(64) NOT NULL CHECK (attack_stage IN ('CREDENTIAL_ATTACK', 'POSSIBLE_ACCOUNT_COMPROMISE')),
    first_detection_at TIMESTAMPTZ NOT NULL,
    last_detection_at TIMESTAMPTZ NOT NULL,
    anchor_detection_id UUID NOT NULL,
    latest_detection_id UUID NOT NULL,
    latest_source_event_id UUID NOT NULL,
    latest_feature_snapshot_id UUID NOT NULL,
    detection_count INTEGER NOT NULL CHECK (detection_count > 0),
    observed_patterns VARCHAR(128) NOT NULL,
    max_unique_failed_accounts INTEGER NOT NULL CHECK (max_unique_failed_accounts >= 0),
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 95),
    severity VARCHAR(16) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    risk_factors VARCHAR(256) NOT NULL,
    revision BIGINT NOT NULL CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    closed_at TIMESTAMPTZ NULL
);

CREATE INDEX ix_security_campaign_scope
    ON security_campaign (tenant_id, attack_family, status, last_detection_at DESC);

CREATE TABLE campaign_detection (
    detection_event_id UUID PRIMARY KEY,
    campaign_id UUID NOT NULL REFERENCES security_campaign(campaign_id),
    detection_variant VARCHAR(32) NOT NULL CHECK (detection_variant IN ('CONCENTRATED', 'DISTRIBUTED', 'SUCCESS_TRANSITION')),
    occurred_at TIMESTAMPTZ NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL,
    source_event_id UUID NOT NULL,
    feature_snapshot_id UUID NOT NULL
);

CREATE INDEX ix_campaign_detection_campaign ON campaign_detection (campaign_id, occurred_at);
