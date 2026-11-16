-- D47 cloud posture (Prowler). A cloud scan: path = cloud = the provider (aws | azure | gcp, also the findings' asset),
-- cloud_accounts = the accounts (AWS account, Azure subscription, GCP project) its results came from (a finding of
-- another account is never fixed by it), cloud_results = Prowler's result counts {"pass", "fail", "manual", "muted"}.
ALTER TABLE scan ADD COLUMN cloud text CHECK (cloud IN ('aws', 'azure', 'gcp')),
    ADD COLUMN cloud_accounts text[], ADD COLUMN cloud_results jsonb;
-- cloud finding fields: account, region, service of the resource; compliance = {"<framework>": ["<requirement>", …]}.
ALTER TABLE finding ADD COLUMN account text, ADD COLUMN region text, ADD COLUMN service text, ADD COLUMN compliance jsonb;

-- What the worker reports at start (like git_provider): is a provider's cloud scanning configured, and which API hosts
-- its scans can reach (GET /v1/outbound, D50). The api never sees the credentials.
CREATE TABLE cloud_provider (
    name       text PRIMARY KEY CHECK (name IN ('aws', 'azure', 'gcp')),
    configured boolean NOT NULL,
    hosts      text[] NOT NULL DEFAULT '{}',
    updated_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON cloud_provider TO berite_api;
GRANT SELECT, INSERT, UPDATE ON cloud_provider TO berite_worker;
