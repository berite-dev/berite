-- Code findings merged across scanners: one finding, one finding_source row per scanner. A source whose own
-- fingerprint is not the finding's key keeps it in src_key, so its next report finds the merged finding again.
-- Existing rows keep NULL (their key is their own). Indexes need no grant: the table grants cover them.
ALTER TABLE finding_source ADD COLUMN src_key text;
CREATE INDEX finding_source_src_key ON finding_source (src_key) WHERE src_key IS NOT NULL;
-- the merge looks up an asset's code findings at one file and line; the file hashed: a path can be too long to index
CREATE INDEX finding_sast_spot ON finding (asset, md5(file), line) WHERE kind = 'sast';
