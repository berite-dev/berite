-- VEX: OpenVEX and CycloneDX VEX statements ignore dependency findings with reason vex (not_affected, fixed) or
-- annotate them (affected, under_investigation). Set and cleared on every scan and at upload/delete, like ignore_file.
ALTER TABLE finding DROP CONSTRAINT finding_ignored_reason_check,
    ADD CONSTRAINT finding_ignored_reason_check CHECK (ignored_reason IN ('false_positive', 'accepted_risk', 'ignore_file', 'vex')),
    ADD COLUMN aliases text[] NOT NULL DEFAULT '{}', -- dependency: every id and alias of its sources, sorted (set on upsert)
    ADD COLUMN vex jsonb;                           -- the statement that applies now (any status); NULL = none
ALTER TABLE scan ADD COLUMN vex jsonb;              -- {files, documents, statements, ignored, …}; NULL = no VEX at all

CREATE TABLE vex_document (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    asset       text NOT NULL,                     -- base asset (repo URL, image ref, sbom://…, path)
    source      text NOT NULL CHECK (source IN ('upload', 'sbom')),
    scan_id     bigint REFERENCES scan (id) ON DELETE CASCADE, -- the SBOM import it came with; NULL = upload
    format      text NOT NULL CHECK (format IN ('openvex', 'cyclonedx')),
    doc_id      text NOT NULL,                     -- OpenVEX @id, CycloneDX serialNumber
    version     integer NOT NULL,
    author      text NOT NULL DEFAULT '',
    issued_at   timestamptz,
    uploaded_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (asset, doc_id)
);
CREATE TABLE vex_statement (
    document_id   bigint NOT NULL REFERENCES vex_document (id) ON DELETE CASCADE,
    vulns         text[] NOT NULL,                 -- name + aliases
    purl          text NOT NULL,                   -- normalised: no qualifiers/subpath; no version = every version or vers
    vers          text NOT NULL DEFAULT '',        -- a vers range (CycloneDX affects[].versions[].range); '' = none
    status        text NOT NULL CHECK (status IN ('not_affected', 'affected', 'fixed', 'under_investigation')),
    justification text NOT NULL DEFAULT '' CHECK (char_length(justification) <= 500),
    note          text NOT NULL DEFAULT '' CHECK (char_length(note) <= 500),
    action        text NOT NULL DEFAULT '' CHECK (char_length(action) <= 500),
    ts            timestamptz NOT NULL
);
CREATE INDEX vex_statement_purl ON vex_statement (purl);
CREATE INDEX vex_statement_document ON vex_statement (document_id); -- the cascade from vex_document

GRANT SELECT, INSERT, DELETE ON vex_document, vex_statement TO berite_api;    -- POST/GET/DELETE /v1/vex
GRANT SELECT, INSERT, DELETE ON vex_document, vex_statement TO berite_worker; -- VEX embedded in an imported SBOM
GRANT UPDATE (vex) ON finding TO berite_api; -- apply at upload/delete; the status columns are already granted (triage)
