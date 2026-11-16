-- Manual rollback: psql "$DATABASE_URL" -f migrations/0008_dast.down.sql (as the owner role)
-- dast findings and scans have no meaning without these columns: they are deleted (finding_source rows cascade).
DELETE FROM finding WHERE kind = 'dast';
DELETE FROM job WHERE kind = 'scan.run' AND payload->>'scan_id' IN (SELECT id::text FROM scan WHERE target IS NOT NULL);
DELETE FROM scan WHERE target IS NOT NULL; -- only dast findings pointed at these scans
ALTER TABLE finding DROP COLUMN IF EXISTS url, DROP COLUMN IF EXISTS method, DROP COLUMN IF EXISTS parameter, DROP COLUMN IF EXISTS evidence;
ALTER TABLE scan DROP COLUMN IF EXISTS target;
DELETE FROM schema_migrations WHERE version = '0008_dast';
