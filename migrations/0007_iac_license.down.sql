-- Manual rollback: psql "$DATABASE_URL" -f migrations/0007_iac_license.down.sql (as the owner role)
-- License findings cannot exist under the old CHECK: they are deleted (their finding_source rows cascade).
DELETE FROM finding WHERE kind = 'license';
DROP INDEX IF EXISTS finding_kind_id;
ALTER TABLE scan DROP COLUMN IF EXISTS findings_by_kind;
ALTER TABLE finding DROP COLUMN IF EXISTS description, DROP COLUMN IF EXISTS resource, DROP COLUMN IF EXISTS resolution,
    DROP COLUMN IF EXISTS refs, DROP COLUMN IF EXISTS license,
    DROP CONSTRAINT finding_kind_check,
    ADD CONSTRAINT finding_kind_check CHECK (kind IN ('code', 'dependency', 'secret', 'iac', 'container', 'dast', 'cloud', 'pentest'));
DELETE FROM schema_migrations WHERE version = '0007_iac_license';
