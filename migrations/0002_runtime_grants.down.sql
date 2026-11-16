-- Manual rollback: psql "$DATABASE_URL" -f migrations/0002_runtime_grants.down.sql (as the owner role)
REVOKE ALL ON schema_migrations, waitlist, scan, job, finding FROM berite_api, berite_worker;
DELETE FROM schema_migrations WHERE version = '0002_runtime_grants';
