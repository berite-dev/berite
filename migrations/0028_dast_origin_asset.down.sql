-- Manual rollback: psql "$DATABASE_URL" -f migrations/0028_dast_origin_asset.down.sql (as the owner role)
-- Nothing to undo: the path a finding was stored under is gone; an older binary reads the moved rows as they are.
DELETE FROM schema_migrations WHERE version = '0028_dast_origin_asset';
