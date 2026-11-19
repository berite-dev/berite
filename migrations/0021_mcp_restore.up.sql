-- D70-04: a restore over MCP keeps a trace of the decision it undid. The note "[via MCP] restored (was ignored as
-- <reason>: <note>)" stays on the finding once it is no longer ignored; any other note still goes with the ignore.
ALTER TABLE finding DROP CONSTRAINT finding_ignored_fields,
    ADD CONSTRAINT finding_ignored_fields CHECK ((status = 'ignored') = (ignored_reason IS NOT NULL AND ignored_at IS NOT NULL)
        AND (status = 'ignored' OR ignored_note IS NULL OR ignored_note LIKE '[via MCP] restored%'));
