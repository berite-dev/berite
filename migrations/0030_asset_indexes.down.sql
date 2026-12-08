-- Manual rollback: psql "$DATABASE_URL" -f migrations/0030_asset_indexes.down.sql (as the owner role)
DROP INDEX IF EXISTS finding_asset_kind;
DROP INDEX IF EXISTS scan_path_id;
DELETE FROM schema_migrations WHERE version = '0030_asset_indexes';
