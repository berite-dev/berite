-- Manual rollback: psql "$DATABASE_URL" -f migrations/0024_sbom_import.down.sql (as the owner role)
-- SBOM imports and their findings have no meaning without these: they are deleted (finding_source rows cascade).
DELETE FROM finding WHERE asset LIKE 'sbom://%';
DELETE FROM job WHERE kind = 'scan.run' AND payload->>'scan_id' IN (SELECT id::text FROM scan WHERE type = 'sbom');
DELETE FROM scan WHERE type = 'sbom'; -- import_component rows cascade
DROP TABLE IF EXISTS import_component;
ALTER TABLE scan DROP COLUMN IF EXISTS sbom,
    DROP CONSTRAINT scan_type_check,
    ADD CONSTRAINT scan_type_check CHECK (type IN ('scan', 'import'));
DELETE FROM schema_migrations WHERE version = '0024_sbom_import';
