ALTER TABLE security_campaign
    ADD COLUMN response_targets TEXT NOT NULL DEFAULT '';

ALTER TABLE campaign_detection
    ADD COLUMN source_ip VARCHAR(45) NULL;
