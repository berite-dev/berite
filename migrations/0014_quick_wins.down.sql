REVOKE INSERT ON scan, job FROM berite_worker;
ALTER TABLE finding DROP COLUMN reachable;
ALTER TABLE scan DROP COLUMN image, DROP COLUMN image_digest;
