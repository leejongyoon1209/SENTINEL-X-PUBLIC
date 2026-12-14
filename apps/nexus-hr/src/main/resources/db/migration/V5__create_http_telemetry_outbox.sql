CREATE TABLE http_telemetry_outbox (
    event_id UUID PRIMARY KEY,
    collection_run_id UUID NOT NULL,
    topic VARCHAR(255) NOT NULL CHECK (topic IN (
        'sentinel.telemetry.v2.http-request',
        'sentinel.telemetry.v2.http-response'
    )),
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
    CONSTRAINT ck_http_telemetry_payload CHECK (
        (status = 'REJECTED' AND payload IS NULL AND payload_sha256 IS NULL)
        OR (status <> 'REJECTED' AND payload IS NOT NULL AND payload_sha256 ~ '^[0-9a-f]{64}$')
    )
);

CREATE INDEX ix_http_telemetry_outbox_pending
    ON http_telemetry_outbox (status, next_attempt_at, created_at, event_id);

-- Collection-completeness evidence, not a mutable source event. It is written
-- at trusted ingress so a process exit before a terminal callback remains OPEN.
CREATE TABLE http_telemetry_lifecycle (
    collection_run_id UUID NOT NULL,
    request_id CHAR(32) NOT NULL CHECK (request_id ~ '^[0-9a-f]{32}$'),
    ingress_time TIMESTAMPTZ NOT NULL,
    state VARCHAR(24) NOT NULL CHECK (state IN ('OPEN','TERMINAL_COMPLETE','TERMINAL_INCOMPLETE')),
    terminal_at TIMESTAMPTZ NULL,
    request_event_id UUID NULL REFERENCES http_telemetry_outbox(event_id),
    response_event_id UUID NULL REFERENCES http_telemetry_outbox(event_id),
    PRIMARY KEY (collection_run_id, request_id),
    CONSTRAINT ck_http_telemetry_lifecycle_terminal CHECK (
        (state = 'OPEN' AND terminal_at IS NULL AND request_event_id IS NULL AND response_event_id IS NULL)
        OR (state <> 'OPEN' AND terminal_at IS NOT NULL)
    )
);

CREATE INDEX ix_http_telemetry_lifecycle_state
    ON http_telemetry_lifecycle (collection_run_id, state, ingress_time);
