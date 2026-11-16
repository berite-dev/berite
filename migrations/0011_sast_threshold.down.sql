-- Manual rollback: psql "$DATABASE_URL" -f migrations/0011_sast_threshold.down.sql (as the owner role)
ALTER TABLE scan DROP COLUMN IF EXISTS sast_not_reported;
DELETE FROM schema_migrations WHERE version = '0011_sast_threshold';
