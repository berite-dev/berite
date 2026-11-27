-- Undo 0023: the api's table-wide INSERT on job comes back and the check goes.
ALTER TABLE job DROP CONSTRAINT job_attempts;
REVOKE INSERT (kind, payload, max_attempts) ON job FROM berite_api;
GRANT INSERT ON job TO berite_api;
