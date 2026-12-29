-- Images from a registry (Harbor): type registry is a scan of one line of BERITE_SCAN_REGISTRY_IMAGES. path and image
-- both hold the line's name (<host>/<line>), which is its findings' asset; image_digest stays NULL, as it groups the
-- names of one local image, while two lines on one image today can point at two tomorrow.
ALTER TABLE scan DROP CONSTRAINT scan_type_check,
    ADD CONSTRAINT scan_type_check CHECK (type IN ('scan', 'import', 'sbom', 'registry')),
    -- {tag, digest, platform, size, pushed_at, message, same_as, max_bytes, max_files}, what the last try found; NULL =
    -- another type, or no answer yet. same_as: the full scan whose image this still is, so nothing was downloaded.
    ADD COLUMN registry jsonb;
-- What only the worker knows: whether it has the registry's login.
CREATE TABLE registry_state (
    id         smallint PRIMARY KEY CHECK (id = 1),
    login_set  boolean NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON registry_state TO berite_api;
GRANT SELECT, INSERT, UPDATE ON registry_state TO berite_worker;
