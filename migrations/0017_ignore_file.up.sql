-- D60: .beriteignore. A finding whose file matches a pattern of the scanned tree's root .beriteignore is ignored with
-- reason ignore_file (set and cleared by the worker on every scan; PATCH /v1/findings still takes only the two
-- hand-made reasons). scan.ignore_file = {patterns, ignored, gaps}; NULL = no .beriteignore / not a path or repo scan.
ALTER TABLE finding DROP CONSTRAINT finding_ignored_reason_check,
    ADD CONSTRAINT finding_ignored_reason_check CHECK (ignored_reason IN ('false_positive', 'accepted_risk', 'ignore_file'));
ALTER TABLE scan ADD COLUMN ignore_file jsonb;
