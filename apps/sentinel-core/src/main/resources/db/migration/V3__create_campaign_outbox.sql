CREATE TABLE campaign_outbox (
    event_id UUID PRIMARY KEY,
    aggregate_type VARCHAR(64) NOT NULL CHECK (aggregate_type = 'SECURITY_CAMPAIGN'),
    aggregate_id UUID NOT NULL,
    campaign_revision BIGINT NOT NULL CHECK (campaign_revision > 0),
    event_action VARCHAR(32) NOT NULL CHECK (event_action IN ('CREATED', 'UPDATED', 'ESCALATED', 'CLOSED')),
    topic VARCHAR(255) NOT NULL CHECK (topic <> ''),
    payload JSONB NOT NULL,
    status VARCHAR(16) NOT NULL CHECK (status IN ('PENDING', 'PUBLISHED')),
    created_at TIMESTAMPTZ NOT NULL,
    published_at TIMESTAMPTZ NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_attempt_at TIMESTAMPTZ NULL,
    CONSTRAINT uq_campaign_outbox_revision UNIQUE (aggregate_id, campaign_revision, event_action),
    CONSTRAINT ck_campaign_outbox_publication_time CHECK (
        (status = 'PENDING' AND published_at IS NULL)
        OR (status = 'PUBLISHED' AND published_at IS NOT NULL)
    )
);

CREATE INDEX ix_campaign_outbox_pending
    ON campaign_outbox (status, created_at, aggregate_id, campaign_revision);

CREATE INDEX ix_campaign_outbox_aggregate
    ON campaign_outbox (aggregate_id, campaign_revision);
