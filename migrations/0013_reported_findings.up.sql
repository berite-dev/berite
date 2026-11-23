-- dup_ratio = raw_findings / reported_findings: the findings a scan reported, open and ignored. NULL on
-- older scans: the API falls back to findings (open only).
ALTER TABLE scan ADD COLUMN reported_findings int;
