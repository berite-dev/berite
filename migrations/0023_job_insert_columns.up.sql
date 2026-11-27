-- The api only enqueues: it may set kind, payload and max_attempts, never attempts, run_at or the lease, and no
-- row may hold values the worker's retry math can't take.
REVOKE INSERT ON job FROM berite_api;
GRANT INSERT (kind, payload, max_attempts) ON job TO berite_api;
UPDATE job SET attempts = greatest(attempts, 0), max_attempts = least(greatest(max_attempts, 1), 10)
    WHERE attempts < 0 OR max_attempts NOT BETWEEN 1 AND 10;
ALTER TABLE job ADD CONSTRAINT job_attempts CHECK (attempts >= 0 AND max_attempts BETWEEN 1 AND 10);
