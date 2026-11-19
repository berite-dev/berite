-- Undo 0021: restore notes go (an older binary allows a note only while ignored).
UPDATE finding SET ignored_note = NULL WHERE status <> 'ignored' AND ignored_note IS NOT NULL;
ALTER TABLE finding DROP CONSTRAINT finding_ignored_fields,
    ADD CONSTRAINT finding_ignored_fields CHECK ((status = 'ignored') = (ignored_reason IS NOT NULL AND ignored_at IS NOT NULL)
        AND (status = 'ignored' OR ignored_note IS NULL));
