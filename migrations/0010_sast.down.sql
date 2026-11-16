-- Manual rollback: psql "$DATABASE_URL" -f migrations/0010_sast.down.sql (as the owner role)
-- sast findings and import scans have no meaning without these columns: they are deleted (finding_source rows cascade).
DELETE FROM finding WHERE kind = 'sast';
DELETE FROM job WHERE kind = 'scan.run' AND payload->>'scan_id' IN (SELECT id::text FROM scan WHERE type = 'import');
DELETE FROM scan WHERE type = 'import'; -- import_result rows cascade
DROP TABLE IF EXISTS import_result;
ALTER TABLE scan DROP COLUMN IF EXISTS type;
ALTER TABLE finding DROP COLUMN IF EXISTS cwe, DROP COLUMN IF EXISTS snippet, DROP COLUMN IF EXISTS confidence,
    DROP CONSTRAINT finding_kind_check,
    ADD CONSTRAINT finding_kind_check CHECK (kind IN ('code', 'dependency', 'secret', 'iac', 'license', 'container', 'dast', 'cloud', 'pentest'));
DELETE FROM schema_migrations WHERE version = '0010_sast';
