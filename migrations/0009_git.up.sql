-- D39, GitHub + GitLab: registered remote repos, repo scans (clone of a ref), PR/MR scans that post feedback.
CREATE TABLE repo (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    provider   text NOT NULL CHECK (provider IN ('github', 'gitlab')),
    url        text NOT NULL CHECK (url ~ '^https://[^@/?#]+/[^@?#]+$'), -- canonical https://host/owner/repo: no .git, no credentials
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX repo_url ON repo (lower(url)); -- GitHub and GitLab paths are case-insensitive; webhooks look repos up by it

-- What the worker reports at start: is a provider token set? The api never sees the tokens (they stay in the worker).
CREATE TABLE git_provider (
    name       text PRIMARY KEY CHECK (name IN ('github', 'gitlab')),
    token_set  boolean NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- A repo scan: path = the repo URL (the asset, also after the repo is deleted), ref = what was asked for (branch, sha,
-- HEAD), commit_sha = what was scanned, pr = PR/MR number when the scan came from a PR/MR webhook (feedback goes there).
ALTER TABLE scan
    ADD COLUMN repo_id    bigint REFERENCES repo (id) ON DELETE SET NULL,
    ADD COLUMN ref        text,
    ADD COLUMN commit_sha text,
    ADD COLUMN pr         integer;

GRANT SELECT, INSERT, DELETE ON repo TO berite_api;  -- POST/GET/DELETE /v1/repos, webhook lookups
GRANT SELECT ON repo TO berite_worker;               -- clone URL + provider of a repo scan
GRANT SELECT ON git_provider TO berite_api;          -- GET /v1/repos reports token_set
GRANT SELECT, INSERT, UPDATE ON git_provider TO berite_worker;
