\getenv app_password APP_PASSWORD
\getenv api_password API_PASSWORD
\getenv worker_password WORKER_PASSWORD
-- No app process logs in as the bootstrap superuser `berite`.
--   berite_app     owns the tables; used only by the one-shot `berite migrate` (the only path that runs DDL)
--   berite_api     api, DML only
--   berite_worker  worker, DML only
-- Table grants for the runtime roles are in migrations/0002_runtime_grants.up.sql (on a fresh volume the tables
-- only exist after migrate), so the roles must exist before migrate runs: compose orders db-init → migrate.
-- Run by db-init on every `compose up` (idempotent); passwords come from POSTGRES_{APP,API,WORKER}_PASSWORD.
SELECT format('CREATE ROLE %I', r) FROM unnest(array['berite_app', 'berite_api', 'berite_worker']) r
  WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) \gexec
ALTER ROLE berite_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'app_password';
ALTER ROLE berite_api WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'api_password';
ALTER ROLE berite_worker WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'worker_password';
-- Only the owner creates objects; the runtime roles keep PG16's default (USAGE on public via PUBLIC, no CREATE).
GRANT USAGE, CREATE ON SCHEMA public TO berite_app;
-- Tables an older install created as the superuser: hand them over (owned sequences and indexes move with them).
SELECT format('ALTER TABLE public.%I OWNER TO berite_app', tablename)
  FROM pg_tables WHERE schemaname = 'public' AND tableowner <> 'berite_app' \gexec
