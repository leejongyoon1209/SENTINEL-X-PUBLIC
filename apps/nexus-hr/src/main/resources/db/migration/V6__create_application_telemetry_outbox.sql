CREATE TABLE application_telemetry_outbox (
    event_id UUID PRIMARY KEY,
    collection_run_id UUID NOT NULL,
    topic VARCHAR(255) NOT NULL CHECK (topic = 'sentinel.telemetry.v2.application'),
    partition_key VARCHAR(64) NOT NULL CHECK (partition_key <> ''),
    payload TEXT NULL,
    payload_sha256 CHAR(64) NULL,
    status VARCHAR(16) NOT NULL CHECK (status IN ('PENDING','PUBLISHED','FAILED','REJECTED')),
    created_at TIMESTAMPTZ NOT NULL,
    next_attempt_at TIMESTAMPTZ NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_attempt_at TIMESTAMPTZ NULL,
    published_at TIMESTAMPTZ NULL,
    last_failure_category VARCHAR(64) NULL,
    CONSTRAINT ck_application_telemetry_payload CHECK (
        (status = 'REJECTED' AND payload IS NULL AND payload_sha256 IS NULL)
        OR (status <> 'REJECTED' AND payload IS NOT NULL AND payload_sha256 ~ '^[0-9a-f]{64}$')
    )
);

CREATE INDEX ix_application_telemetry_outbox_pending
    ON application_telemetry_outbox (status, next_attempt_at, created_at, event_id);

CREATE TABLE application_telemetry_lifecycle (
    collection_run_id UUID NOT NULL,
    operation_id UUID NOT NULL,
    request_id CHAR(32) NOT NULL CHECK (request_id ~ '^[0-9a-f]{32}$'),
    action VARCHAR(64) NOT NULL CHECK (action ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    resource_class VARCHAR(64) NOT NULL CHECK (resource_class ~ '^[A-Z][A-Z0-9_]{0,63}$'),
    started_at TIMESTAMPTZ NOT NULL,
    state VARCHAR(24) NOT NULL CHECK (state IN ('OPEN','TERMINAL_COMPLETE','TERMINAL_INCOMPLETE')),
    terminal_at TIMESTAMPTZ NULL,
    event_id UUID NULL REFERENCES application_telemetry_outbox(event_id),
    PRIMARY KEY (collection_run_id, operation_id),
    CONSTRAINT ck_application_telemetry_lifecycle_terminal CHECK (
        (state = 'OPEN' AND terminal_at IS NULL AND event_id IS NULL)
        OR (state <> 'OPEN' AND terminal_at IS NOT NULL)
    )
);

CREATE INDEX ix_application_telemetry_lifecycle_state
    ON application_telemetry_lifecycle (collection_run_id, state, started_at);
