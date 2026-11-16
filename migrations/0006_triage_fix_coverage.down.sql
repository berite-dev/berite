-- Manual rollback: psql "$DATABASE_URL" -f migrations/0006_triage_fix_coverage.down.sql (as the owner role)
-- Ignored findings keep status 'ignored' (0001 allows it; the older upsert and fixed-marking leave it alone).
REVOKE UPDATE (status, ignored_reason, ignored_note, ignored_at) ON finding FROM berite_api;
ALTER TABLE finding DROP CONSTRAINT IF EXISTS finding_ignored_fields, DROP COLUMN IF EXISTS ignored_reason,
    DROP COLUMN IF EXISTS ignored_note, DROP COLUMN IF EXISTS ignored_at, DROP COLUMN IF EXISTS fixed_in;
ALTER TABLE scan DROP COLUMN IF EXISTS unchecked_dependencies, DROP COLUMN IF EXISTS coverage_gaps;
DELETE FROM schema_migrations WHERE version = '0006_triage_fix_coverage';
