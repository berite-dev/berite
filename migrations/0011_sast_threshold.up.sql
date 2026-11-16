-- D42: Bandit/gosec reports below BERITE_SAST_MIN_SEVERITY are not stored; a scan counts them here,
-- {"count": n, "by_tool": {"bandit": n, "gosec": n}, "min_severity": "medium"}. NULL: no SAST run (dast, import, older scans).
ALTER TABLE scan ADD COLUMN sast_not_reported jsonb;
