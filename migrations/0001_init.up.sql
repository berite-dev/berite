-- Waitlist: email + consent timestamp only (data minimisation).
CREATE TABLE waitlist (
    email      text PRIMARY KEY CHECK (email = lower(email) AND length(email) <= 254),
    consent_at timestamptz NOT NULL
);

CREATE TABLE scan (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    path        text NOT NULL,
    scanner     text NOT NULL,
    status      text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
    error       text,
    findings    integer,
    created_at  timestamptz NOT NULL DEFAULT now(),
    started_at  timestamptz,
    finished_at timestamptz
);

-- Job queue (Go replacement for pg-boss, docs/backend/decisions.md): FOR UPDATE SKIP LOCKED + LISTEN/NOTIFY.
-- Done jobs are deleted; rows with attempts >= max_attempts stay as the dead-letter list.
CREATE TABLE job (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind         text NOT NULL,
    payload      jsonb NOT NULL,
    attempts     integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 3,
    run_at       timestamptz NOT NULL DEFAULT now(),
    locked_until timestamptz,
    last_error   text,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX job_due ON job (run_at) WHERE attempts < max_attempts;

-- ADR-0004, simplified: asset = scanned path, finding_source folded into scanner + rule_id.
-- key = fingerprint per kind (docs/architecture/scanning.md §5); raw secret values are never stored.
CREATE TABLE finding (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key               text NOT NULL UNIQUE,
    asset             text NOT NULL,
    kind              text NOT NULL CHECK (kind IN ('code', 'dependency', 'secret', 'iac', 'container', 'dast', 'cloud', 'pentest')),
    scanner           text NOT NULL,
    rule_id           text NOT NULL,
    title             text NOT NULL,
    file              text NOT NULL,
    line              integer,
    severity          text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    status            text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'fixed', 'ignored')),
    first_seen        timestamptz NOT NULL DEFAULT now(),
    last_seen         timestamptz NOT NULL DEFAULT now(),
    last_seen_scan_id bigint NOT NULL REFERENCES scan (id),
    fixed_at          timestamptz
);
CREATE INDEX finding_asset_open ON finding (asset, scanner) WHERE status = 'open';
CREATE INDEX finding_last_scan ON finding (last_seen_scan_id);
