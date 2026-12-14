ALTER TABLE campaign_detection
    ADD COLUMN explanation_available BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE campaign_detection
SET explanation_available = TRUE
WHERE matched_rules <> ''
   OR reason_codes <> ''
   OR evidence IS NOT NULL;
