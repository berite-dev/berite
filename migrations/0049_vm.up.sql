-- VMs that send their own report, so Berite holds no login for a server. hash is of the one token that may send it, and
-- that token can do nothing else. Scans and findings of a VM have the asset vm://<name>.
CREATE TABLE vm (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name        text NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'),
    hash        bytea NOT NULL UNIQUE CHECK (octet_length(hash) = 32),
    created_at  timestamptz NOT NULL DEFAULT now(),
    reported_at timestamptz -- null: no report yet
);
CREATE UNIQUE INDEX vm_name ON vm (lower(name));
GRANT SELECT, INSERT, DELETE, UPDATE (reported_at) ON vm TO berite_api;

ALTER TABLE scan DROP CONSTRAINT scan_type_check,
    ADD CONSTRAINT scan_type_check CHECK (type IN ('scan', 'import', 'sbom', 'registry', 'vm')),
    ADD COLUMN vm jsonb; -- {os, kernel, reboot, packages, kernel_package}; null = another type
