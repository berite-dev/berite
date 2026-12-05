-- Manual rollback: psql "$DATABASE_URL" -f migrations/0027_webhook_close.down.sql (as the owner role)
REVOKE UPDATE (fixed_at) ON finding FROM berite_api;
GRANT INSERT, DELETE ON vex_document, vex_statement TO berite_worker;
DELETE FROM schema_migrations WHERE version = '0027_webhook_close';
