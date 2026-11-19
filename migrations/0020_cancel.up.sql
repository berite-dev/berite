-- D73: cancel a scan. A new final status canceled (like failed, it never opens, fixes or reopens a finding).
-- cancel_requested_at: set by the api (POST /v1/scans/{id}/cancel) on a queued or running scan; the worker reads it
-- with each progress write and stops the attempt. saving_at: set by the worker once a scan has all its results and starts
-- writing them (seconds); from then on a cancel is refused (409), so a scan is never half saved.
ALTER TABLE scan DROP CONSTRAINT scan_status_check,
    ADD CONSTRAINT scan_status_check CHECK (status IN ('queued', 'running', 'done', 'failed', 'canceled')),
    ADD COLUMN cancel_requested_at timestamptz, ADD COLUMN saving_at timestamptz;
-- The api may change only what a cancel changes (SEC-06: it had SELECT, INSERT).
GRANT UPDATE (status, error, finished_at, cancel_requested_at) ON scan TO berite_api;
