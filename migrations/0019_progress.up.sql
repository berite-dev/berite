-- D71: a scan's progress, {"total", "done", "running": [labels], "updated_at"}, written by the worker during each
-- attempt (a retry restarts it) and kept after the scan ends. NULL = no attempt started yet, or a scan from before 0019.
-- The runtime roles' table-level grants (0002: api SELECT, worker SELECT/UPDATE) cover the new column.
ALTER TABLE scan ADD COLUMN progress jsonb;
