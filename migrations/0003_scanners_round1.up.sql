-- Scanner round 1 (D23): many scanners per scan, deduped findings with one source row per scanner (ADR-0004).
ALTER TABLE scan
    ADD COLUMN raw_findings   integer, -- reports from all scanners before dedupe; dup ratio = raw_findings / findings
    ADD COLUMN new_findings   integer, -- findings first seen in this scan
    ADD COLUMN fixed_findings integer; -- open findings of the asset this scan no longer reported

ALTER TABLE finding
    ADD COLUMN purl               text,   -- dependency: package purl with version, as last reported
    ADD COLUMN first_seen_scan_id bigint REFERENCES scan (id);

-- One row per scanner that reported the finding; rule_id is that scanner's own id (GHSA-…, CVE-…, rule name).
CREATE TABLE finding_source (
    finding_id        bigint NOT NULL REFERENCES finding (id) ON DELETE CASCADE,
    scanner           text NOT NULL,
    rule_id           text NOT NULL,
    first_seen        timestamptz NOT NULL DEFAULT now(),
    last_seen_scan_id bigint NOT NULL REFERENCES scan (id),
    PRIMARY KEY (finding_id, scanner)
);
CREATE INDEX finding_source_last_scan ON finding_source (last_seen_scan_id);

-- Existing (Gitleaks) findings get their one source row.
INSERT INTO finding_source (finding_id, scanner, rule_id, first_seen, last_seen_scan_id)
    SELECT id, scanner, rule_id, first_seen, last_seen_scan_id FROM finding;

GRANT SELECT ON finding_source TO berite_api;                  -- GET /v1/findings sources
GRANT SELECT, INSERT, UPDATE ON finding_source TO berite_worker; -- upsert + SARIF export; deletes cascade from finding
