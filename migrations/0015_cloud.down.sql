-- Manual rollback: psql "$DATABASE_URL" -f migrations/0015_cloud.down.sql (as the owner role)
-- cloud findings and scans have no meaning without these columns: they are deleted (finding_source rows cascade).
DROP TABLE IF EXISTS cloud_provider;
DELETE FROM finding WHERE kind = 'cloud';
DELETE FROM job WHERE kind = 'scan.run' AND payload->>'scan_id' IN (SELECT id::text FROM scan WHERE cloud IS NOT NULL);
DELETE FROM scan WHERE cloud IS NOT NULL; -- only cloud findings pointed at these scans
ALTER TABLE finding DROP COLUMN IF EXISTS account, DROP COLUMN IF EXISTS region, DROP COLUMN IF EXISTS service, DROP COLUMN IF EXISTS compliance;
ALTER TABLE scan DROP COLUMN IF EXISTS cloud, DROP COLUMN IF EXISTS cloud_accounts, DROP COLUMN IF EXISTS cloud_results;
DELETE FROM schema_migrations WHERE version = '0015_cloud';
