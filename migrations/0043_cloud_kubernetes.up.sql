-- Kubernetes cluster scans (Kubescape): a fifth provider for scans and the worker's report.
ALTER TABLE scan DROP CONSTRAINT scan_cloud_check,
    ADD CONSTRAINT scan_cloud_check CHECK (cloud IN ('aws', 'azure', 'gcp', 'oci', 'kubernetes'));
ALTER TABLE cloud_provider DROP CONSTRAINT cloud_provider_name_check,
    ADD CONSTRAINT cloud_provider_name_check CHECK (name IN ('aws', 'azure', 'gcp', 'oci', 'kubernetes'));
