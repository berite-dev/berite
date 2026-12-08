-- Manual rollback: psql "$DATABASE_URL" -f migrations/0031_cloud_oci.down.sql (as the owner role)
-- OCI scans and their findings go (finding_source rows cascade): an older binary has no OCI.
DELETE FROM finding WHERE kind = 'cloud' AND asset = 'oci';
DELETE FROM job WHERE kind = 'scan.run' AND payload->>'scan_id' IN (SELECT id::text FROM scan WHERE cloud = 'oci');
DELETE FROM scan WHERE cloud = 'oci';
DELETE FROM cloud_provider WHERE name = 'oci';
ALTER TABLE scan DROP CONSTRAINT scan_cloud_check,
    ADD CONSTRAINT scan_cloud_check CHECK (cloud IN ('aws', 'azure', 'gcp'));
ALTER TABLE cloud_provider DROP CONSTRAINT cloud_provider_name_check,
    ADD CONSTRAINT cloud_provider_name_check CHECK (name IN ('aws', 'azure', 'gcp'));
DELETE FROM schema_migrations WHERE version = '0031_cloud_oci';
