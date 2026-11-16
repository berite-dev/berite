-- BUG-12: a fixed finding that a later scan reports again is reopened, and the scan counts it.
ALTER TABLE finding
    ADD COLUMN reopened_at      timestamptz,                  -- last reopen
    ADD COLUMN reopen_count     integer NOT NULL DEFAULT 0,   -- reopens so far
    ADD COLUMN reopened_scan_id bigint REFERENCES scan (id);  -- scan of the last reopen (exact per-scan count, survives retries)
ALTER TABLE scan ADD COLUMN reopened_findings integer;      -- findings this scan reported that were fixed before it
