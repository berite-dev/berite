-- dup_ratio = raw_findings / reported_findings: the findings a scan reported, open and ignored (QA d44 Info). NULL on
-- older scans: the API falls back to findings (open only).
ALTER TABLE scan ADD COLUMN reported_findings int;
