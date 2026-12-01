-- type sbom: an uploaded CycloneDX/SPDX SBOM (POST /v1/imports), matched by the worker like an image's SBOM.
ALTER TABLE scan DROP CONSTRAINT scan_type_check,
    ADD CONSTRAINT scan_type_check CHECK (type IN ('scan', 'import', 'sbom')),
    ADD COLUMN sbom jsonb; -- {format, spec_version, product, version, components, without_purl}; NULL = not an SBOM import

-- An SBOM import's components, validated and normalised by the api, until the worker has written sbom.cdx.json.
CREATE TABLE import_component (
    scan_id  bigint NOT NULL REFERENCES scan (id) ON DELETE CASCADE,
    type     text NOT NULL,   -- CycloneDX component type; SPDX: its primaryPackagePurpose, else library
    grp      text NOT NULL,   -- CycloneDX group (an npm scope, a Maven groupId); '' = none
    name     text NOT NULL,
    version  text NOT NULL,   -- '' = none given
    purl     text,
    cpe      text,
    licenses text[] NOT NULL  -- SPDX ids/expressions as given; NOASSERTION/NONE dropped
);
CREATE INDEX import_component_scan ON import_component (scan_id);

GRANT INSERT ON import_component TO berite_api;              -- POST /v1/imports
GRANT SELECT, DELETE ON import_component TO berite_worker;   -- read once, then delete
