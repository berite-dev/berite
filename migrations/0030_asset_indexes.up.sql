-- The .beriteignore and VEX steps read an asset's findings of every status by kind, and the VEX upload and the
-- SBOM and rescan queries look scans up by path: without these, each reads every finding of the kind or every scan.
-- Indexes need no grant: the runtime roles' table grants cover them.
CREATE INDEX finding_asset_kind ON finding (asset, kind);
CREATE INDEX scan_path_id ON scan (path, id);
