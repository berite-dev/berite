-- Manual rollback: psql "$DATABASE_URL" -f migrations/0004_scan_include_untracked.down.sql (as the owner role)
ALTER TABLE scan DROP COLUMN IF EXISTS include_untracked;
DELETE FROM schema_migrations WHERE version = '0004_scan_include_untracked';
