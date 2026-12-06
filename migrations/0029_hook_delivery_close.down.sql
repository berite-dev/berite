-- Manual rollback: psql "$DATABASE_URL" -f migrations/0029_hook_delivery_close.down.sql (as the owner role)
-- The remembered close deliveries go: an older binary would replay them again.
DELETE FROM hook_delivery WHERE scan_id IS NULL;
ALTER TABLE hook_delivery ALTER COLUMN scan_id SET NOT NULL;
DELETE FROM schema_migrations WHERE version = '0029_hook_delivery_close';
