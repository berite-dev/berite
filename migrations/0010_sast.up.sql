-- D41, SAST: kind sast (Bandit, gosec, SARIF imports), its finding fields, import scans and their staged results.
ALTER TABLE finding DROP CONSTRAINT finding_kind_check,
    ADD CONSTRAINT finding_kind_check CHECK (kind IN ('code', 'dependency', 'secret', 'iac', 'license', 'container', 'dast', 'cloud', 'pentest', 'sast')),
    ADD COLUMN cwe        text[] NOT NULL DEFAULT '{}',                    -- sast: CWE ids ("CWE-78"), sorted; {} = none given
    ADD COLUMN snippet    text CHECK (char_length(snippet) <= 500),        -- sast: the flagged code, redacted like dast evidence
    ADD COLUMN confidence text CHECK (confidence IN ('high', 'medium', 'low')); -- sast: the tool's confidence; NULL = not given

-- type import: a SARIF upload (POST /v1/imports), done by the worker without running a scanner; scanner = the tool names.
ALTER TABLE scan ADD COLUMN type text NOT NULL DEFAULT 'scan' CHECK (type IN ('scan', 'import'));

-- An import's results, validated and normalised by the api, until the worker has turned them into findings (then
-- deleted). plain = the unkeyed fingerprint (sha256 hex); the worker keys it (BERITE_FINGERPRINT_KEY stays in the worker).
CREATE TABLE import_result (
    scan_id     bigint NOT NULL REFERENCES scan (id) ON DELETE CASCADE,
    tool        text NOT NULL,
    rule_id     text NOT NULL,
    title       text NOT NULL,
    description text NOT NULL,
    file        text NOT NULL,
    line        integer NOT NULL,
    snippet     text NOT NULL,
    plain       text NOT NULL,
    severity    text NOT NULL,
    confidence  text NOT NULL,
    cwe         text[] NOT NULL,
    refs        text[] NOT NULL
);
CREATE INDEX import_result_scan ON import_result (scan_id);

GRANT INSERT ON import_result TO berite_api;              -- POST /v1/imports (COPY)
GRANT SELECT, DELETE ON import_result TO berite_worker;   -- read once, then delete
