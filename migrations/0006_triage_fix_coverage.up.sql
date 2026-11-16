-- D33: triage (ignore a finding, sticky across rescans), fix versions, coverage gaps.
ALTER TABLE finding
    ADD COLUMN ignored_reason text CHECK (ignored_reason IN ('false_positive', 'accepted_risk')),
    ADD COLUMN ignored_note   text CHECK (char_length(ignored_note) <= 500),
    ADD COLUMN ignored_at     timestamptz,
    ADD COLUMN fixed_in       text[] NOT NULL DEFAULT '{}', -- fix versions merged from every scanner; {} = none known
    -- the 3 triage fields are set exactly while the finding is ignored (setting it open clears them)
    ADD CONSTRAINT finding_ignored_fields CHECK ((status = 'ignored') = (ignored_reason IS NOT NULL AND ignored_at IS NOT NULL)
        AND (status = 'ignored' OR ignored_note IS NULL));
ALTER TABLE scan
    ADD COLUMN unchecked_dependencies integer, -- declared dependencies the scan could not check; NULL = not done / older scan
    ADD COLUMN coverage_gaps          jsonb;   -- [{file, ecosystem, count, examples, reason}]

GRANT UPDATE (status, ignored_reason, ignored_note, ignored_at) ON finding TO berite_api; -- PATCH /v1/findings/{id}
