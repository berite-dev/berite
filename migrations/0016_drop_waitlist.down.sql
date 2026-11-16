-- Manual rollback: psql "$DATABASE_URL" -f migrations/0016_drop_waitlist.down.sql (as the owner role)
-- Recreates the empty table and its grant as in 0001_init + 0002_runtime_grants; dropped sign-ups are not restored.
CREATE TABLE IF NOT EXISTS waitlist (
    email      text PRIMARY KEY CHECK (email = lower(email) AND length(email) <= 254),
    consent_at timestamptz NOT NULL
);
GRANT INSERT ON waitlist TO berite_api;
DELETE FROM schema_migrations WHERE version = '0016_drop_waitlist';
