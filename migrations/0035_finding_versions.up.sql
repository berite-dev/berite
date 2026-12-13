-- A dependency finding merges every installed version of its package that has the vulnerability; VEX matches a
-- versioned statement against all of them. NULL = a row from before (or not a dependency): its purl's version only.
ALTER TABLE finding ADD COLUMN versions text[];
