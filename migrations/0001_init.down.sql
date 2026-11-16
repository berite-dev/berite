-- Manual rollback: psql "$DATABASE_URL" -f migrations/0001_init.down.sql
DROP TABLE IF EXISTS finding;
DROP TABLE IF EXISTS job;
DROP TABLE IF EXISTS scan;
DROP TABLE IF EXISTS waitlist;
DELETE FROM schema_migrations WHERE version = '0001_init';
