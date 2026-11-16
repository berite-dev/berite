-- Manual rollback: psql "$DATABASE_URL" -f migrations/0009_git.down.sql (as the owner role)
-- Repo scans and their findings (asset = repo URL) have no meaning without these columns: they are deleted.
DELETE FROM finding WHERE asset IN (SELECT path FROM scan WHERE ref IS NOT NULL);
DELETE FROM job WHERE kind = 'scan.run' AND payload->>'scan_id' IN (SELECT id::text FROM scan WHERE ref IS NOT NULL);
DELETE FROM scan WHERE ref IS NOT NULL;
ALTER TABLE scan DROP COLUMN IF EXISTS repo_id, DROP COLUMN IF EXISTS ref, DROP COLUMN IF EXISTS commit_sha, DROP COLUMN IF EXISTS pr;
DROP TABLE IF EXISTS git_provider;
DROP TABLE IF EXISTS repo;
DELETE FROM schema_migrations WHERE version = '0009_git';
