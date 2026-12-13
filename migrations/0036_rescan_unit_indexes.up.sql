-- next_rescan_at looks for a newer scan of the same repo or image ID on every listed scan: without these, each
-- lookup reads every newer scan, so an old page of the scan list grows with the square of the table.
CREATE INDEX scan_repo_id ON scan (repo_id, id) WHERE repo_id IS NOT NULL;
CREATE INDEX scan_image_digest ON scan (image_digest, id) WHERE image_digest IS NOT NULL;
