-- Manual rollback: psql "$DATABASE_URL" -f migrations/0026_crypto.down.sql (as the owner role)
-- crypto findings have no kind without this: they are deleted (finding_source rows cascade).
DELETE FROM finding WHERE kind = 'crypto';
ALTER TABLE scan DROP COLUMN IF EXISTS crypto;
ALTER TABLE finding DROP CONSTRAINT finding_kind_check,
    ADD CONSTRAINT finding_kind_check CHECK (kind IN ('code', 'dependency', 'secret', 'iac', 'license', 'container', 'dast', 'cloud', 'pentest', 'sast'));
DELETE FROM schema_migrations WHERE version = '0026_crypto';
