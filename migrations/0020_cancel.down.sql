-- Undo 0020: canceled scans become failed with error "canceled" (what an older binary can show), the columns and the
-- api's UPDATE grant go.
REVOKE UPDATE (status, error, finished_at, cancel_requested_at) ON scan FROM berite_api;
UPDATE scan SET status = 'failed', error = 'canceled' WHERE status = 'canceled';
ALTER TABLE scan DROP CONSTRAINT scan_status_check,
    ADD CONSTRAINT scan_status_check CHECK (status IN ('queued', 'running', 'done', 'failed')),
    DROP COLUMN cancel_requested_at, DROP COLUMN saving_at;
