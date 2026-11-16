-- SEC-06: api and worker run as DML-only roles; only the owner (who runs `berite migrate`) can change the schema.
-- The roles are created by the deployment (deploy/postgres/app-role.sql) before this runs.
-- Every new table's migration grants its own rows here too; no ALTER DEFAULT PRIVILEGES (the worker must not
-- get new tables by default).
GRANT SELECT ON schema_migrations TO berite_api, berite_worker; -- db.Check at start

GRANT INSERT ON waitlist TO berite_api;                         -- write-only: PGSave uses a target-less ON CONFLICT
GRANT SELECT, INSERT ON scan TO berite_api;                     -- create (RETURNING id) + GET /v1/scans/{id}
GRANT INSERT ON job TO berite_api;                              -- enqueue
GRANT SELECT ON finding TO berite_api;                          -- GET /v1/findings

GRANT SELECT, UPDATE ON scan TO berite_worker;                  -- status, FailStale
GRANT SELECT, UPDATE, DELETE ON job TO berite_worker;           -- claim (FOR UPDATE), retry, delete when done
GRANT SELECT, INSERT, UPDATE, DELETE ON finding TO berite_worker; -- upsert, mark fixed, Rekey (drops duplicates)
