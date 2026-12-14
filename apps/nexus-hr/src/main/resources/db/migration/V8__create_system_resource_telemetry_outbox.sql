CREATE TABLE system_resource_telemetry_outbox (
    event_id UUID PRIMARY KEY,
    collection_run_id UUID NOT NULL,
    topic VARCHAR(255) NOT NULL CHECK (topic = 'sentinel.telemetry.v2.system-resource'),
    partition_key VARCHAR(160) NOT NULL CHECK (partition_key <> ''),
    payload TEXT NULL,
    payload_sha256 CHAR(64) NULL,
    status VARCHAR(16) NOT NULL CHECK (status IN ('PENDING','PUBLISHED','FAILED','REJECTED')),
    created_at TIMESTAMPTZ NOT NULL,
    next_attempt_at TIMESTAMPTZ NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_attempt_at TIMESTAMPTZ NULL,
    published_at TIMESTAMPTZ NULL,
    last_failure_category VARCHAR(64) NULL,
    CONSTRAINT ck_system_resource_telemetry_payload CHECK (
        (status = 'REJECTED' AND payload IS NULL AND payload_sha256 IS NULL)
        OR (status <> 'REJECTED' AND payload IS NOT NULL AND payload_sha256 ~ '^[0-9a-f]{64}$')
    )
);

CREATE INDEX ix_system_resource_telemetry_outbox_pending
    ON system_resource_telemetry_outbox (status, next_attempt_at, created_at, event_id);
