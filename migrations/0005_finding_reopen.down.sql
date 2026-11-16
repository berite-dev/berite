-- Manual rollback: psql "$DATABASE_URL" -f migrations/0005_finding_reopen.down.sql (as the owner role)
ALTER TABLE scan DROP COLUMN IF EXISTS reopened_findings;
ALTER TABLE finding DROP COLUMN IF EXISTS reopened_at, DROP COLUMN IF EXISTS reopen_count, DROP COLUMN IF EXISTS reopened_scan_id;
DELETE FROM schema_migrations WHERE version = '0005_finding_reopen';
