ALTER TABLE campaign_detection
    ADD COLUMN matched_rules TEXT NOT NULL DEFAULT '',
    ADD COLUMN reason_codes TEXT NOT NULL DEFAULT '',
    ADD COLUMN evidence JSONB NULL;

CREATE INDEX ix_campaign_detection_narrative
    ON campaign_detection (campaign_id, occurred_at DESC, detection_event_id ASC);
