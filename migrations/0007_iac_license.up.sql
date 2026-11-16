-- D35, scanner round 2: IaC misconfigurations (Trivy config) and license findings (Grant on the scan's SBOM).
ALTER TABLE finding DROP CONSTRAINT finding_kind_check,
    ADD CONSTRAINT finding_kind_check CHECK (kind IN ('code', 'dependency', 'secret', 'iac', 'license', 'container', 'dast', 'cloud', 'pentest')),
    ADD COLUMN description text,                  -- iac: what is wrong at this resource (Trivy's message)
    ADD COLUMN resource    text,                  -- iac: resource address (aws_instance.app[0]); NULL when the check has none
    ADD COLUMN resolution  text,                  -- iac: how to fix it
    ADD COLUMN refs        text[] NOT NULL DEFAULT '{}', -- iac: reference URLs
    ADD COLUMN license     text;                  -- license: the SPDX id (or name) that was flagged, 'unknown' = none found

ALTER TABLE scan ADD COLUMN findings_by_kind jsonb; -- {"secret": n, "dependency": n, "iac": n, "license": n} of `findings`; NULL = not done / older scan

-- GET /v1/findings?kind=… pages by id within one kind (keyset, newest first).
CREATE INDEX finding_kind_id ON finding (kind, id);
