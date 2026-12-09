-- Manual rollback: psql "$DATABASE_URL" -f migrations/0032_gitea.down.sql (as the owner role)
-- Gitea repos go (their scans keep their findings under the repo URL, repo_id NULL): an older binary has no Gitea.
DELETE FROM hook_delivery WHERE provider = 'gitea';
DELETE FROM git_provider WHERE name = 'gitea';
DELETE FROM repo WHERE provider = 'gitea';
ALTER TABLE repo DROP CONSTRAINT repo_provider_check,
    ADD CONSTRAINT repo_provider_check CHECK (provider IN ('github', 'gitlab'));
ALTER TABLE git_provider DROP CONSTRAINT git_provider_name_check,
    ADD CONSTRAINT git_provider_name_check CHECK (name IN ('github', 'gitlab'));
ALTER TABLE hook_delivery DROP CONSTRAINT hook_delivery_provider_check,
    ADD CONSTRAINT hook_delivery_provider_check CHECK (provider IN ('github', 'gitlab'));
DELETE FROM schema_migrations WHERE version = '0032_gitea';
