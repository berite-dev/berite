-- Manual rollback: psql "$DATABASE_URL" -f migrations/0025_vex.down.sql (as the owner role)
-- Findings ignored by VEX go back to what Triage's restore would give (fixed if fixed_at is set, else open).
UPDATE finding SET status = CASE WHEN fixed_at IS NOT NULL THEN 'fixed' ELSE 'open' END,
    ignored_reason = NULL, ignored_note = NULL, ignored_at = NULL
    WHERE ignored_reason = 'vex';
REVOKE UPDATE (vex) ON finding FROM berite_api;
DROP TABLE IF EXISTS vex_statement;
DROP TABLE IF EXISTS vex_document;
ALTER TABLE scan DROP COLUMN IF EXISTS vex;
ALTER TABLE finding DROP COLUMN IF EXISTS vex, DROP COLUMN IF EXISTS aliases,
    DROP CONSTRAINT finding_ignored_reason_check,
    ADD CONSTRAINT finding_ignored_reason_check CHECK (ignored_reason IN ('false_positive', 'accepted_risk', 'ignore_file'));
DELETE FROM schema_migrations WHERE version = '0025_vex';
