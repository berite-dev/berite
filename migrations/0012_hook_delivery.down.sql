-- Manual rollback: psql "$DATABASE_URL" -f migrations/0012_hook_delivery.down.sql (as the owner role)
DROP TABLE IF EXISTS hook_delivery;
DELETE FROM schema_migrations WHERE version = '0012_hook_delivery';
