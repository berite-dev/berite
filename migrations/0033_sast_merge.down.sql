-- Manual rollback: psql "$DATABASE_URL" -f migrations/0033_sast_merge.down.sql (as the owner role)
-- Merged code findings stay (an older binary reads them, one source row per scanner); only the source keys go.
DROP INDEX IF EXISTS finding_sast_spot;
DROP INDEX IF EXISTS finding_source_src_key;
ALTER TABLE finding_source DROP COLUMN IF EXISTS src_key;
DELETE FROM schema_migrations WHERE version = '0033_sast_merge';
