-- Undo 0017: findings ignored by .beriteignore go back to what Triage's restore would give (fixed if fixed_at is set,
-- else open), then the old reason list and no scan.ignore_file.
UPDATE finding SET status = CASE WHEN fixed_at IS NOT NULL THEN 'fixed' ELSE 'open' END,
    ignored_reason = NULL, ignored_note = NULL, ignored_at = NULL
    WHERE ignored_reason = 'ignore_file';
ALTER TABLE finding DROP CONSTRAINT finding_ignored_reason_check,
    ADD CONSTRAINT finding_ignored_reason_check CHECK (ignored_reason IN ('false_positive', 'accepted_risk'));
ALTER TABLE scan DROP COLUMN ignore_file;
