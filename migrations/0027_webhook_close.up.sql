-- A closed or merged pull/merge request's open findings turn fixed from the webhook (api): only fixed_at is new,
-- status is already granted (triage).
GRANT UPDATE (fixed_at) ON finding TO berite_api;
-- The worker only reads VEX; uploads and SBOM imports (api) write it.
REVOKE INSERT, DELETE ON vex_document, vex_statement FROM berite_worker;
