-- Manual rollback: psql "$DATABASE_URL" -f migrations/0003_scanners_round1.down.sql (as the owner role)
DROP TABLE IF EXISTS finding_source;
ALTER TABLE finding DROP COLUMN IF EXISTS purl, DROP COLUMN IF EXISTS first_seen_scan_id;
ALTER TABLE scan DROP COLUMN IF EXISTS raw_findings, DROP COLUMN IF EXISTS new_findings, DROP COLUMN IF EXISTS fixed_findings;
DELETE FROM schema_migrations WHERE version = '0003_scanners_round1';
