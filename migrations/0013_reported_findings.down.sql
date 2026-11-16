-- Manual rollback: psql "$DATABASE_URL" -f migrations/0013_reported_findings.down.sql (as the owner role)
ALTER TABLE scan DROP COLUMN IF EXISTS reported_findings;
DELETE FROM schema_migrations WHERE version = '0013_reported_findings';
