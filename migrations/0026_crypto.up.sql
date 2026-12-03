-- Crypto assets: image scans inventory certificates, keys and algorithms (Trivy's CycloneDX crypto output) and make
-- kind crypto findings (private keys, expired or expiring certificates, weak keys).
ALTER TABLE finding DROP CONSTRAINT finding_kind_check,
    ADD CONSTRAINT finding_kind_check CHECK (kind IN ('code', 'dependency', 'secret', 'iac', 'license', 'container', 'dast', 'cloud', 'pentest', 'sast', 'crypto'));
-- {certificates, keys, private_keys, algorithms, trust_store, trivy_version}; NULL = not an image scan, or the crypto run was blind
ALTER TABLE scan ADD COLUMN crypto jsonb;
