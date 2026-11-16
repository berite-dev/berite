-- D48 quick wins. Image scans: image = the ref asked for (also the scan's path, the asset), image_digest = the image ID
-- the worker exported. Go reachability: govulncheck's verdict on a Go dependency finding, NULL = unknown / not Go.
ALTER TABLE scan ADD COLUMN image text, ADD COLUMN image_digest text;
ALTER TABLE finding ADD COLUMN reachable boolean;

-- Scheduled rescans (BERITE_RESCAN_INTERVAL): the worker enqueues a copy of an asset's last scan.
GRANT INSERT ON scan, job TO berite_worker;
