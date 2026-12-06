-- A closed or merged pull/merge request's delivery is remembered too, so a replay can't fix its findings again
-- after it was reopened. It queues no scan: NULL.
ALTER TABLE hook_delivery ALTER COLUMN scan_id DROP NOT NULL;
