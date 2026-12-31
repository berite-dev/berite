-- API tokens of an account, for scripts and coding agents. Only the SHA-256 is stored, and each has an end.
CREATE TABLE token (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES account (id) ON DELETE CASCADE,
    name       text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    hash       bytea NOT NULL UNIQUE CHECK (octet_length(hash) = 32),
    read_only  boolean NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX token_account ON token (account_id);

-- The switch of BERITE_API_TOKEN, the one token everybody shared before there were accounts. It stays on at an upgrade.
CREATE TABLE shared_token (
    id      smallint PRIMARY KEY CHECK (id = 1),
    active  boolean NOT NULL,
    used_at timestamptz
);
INSERT INTO shared_token (id, active) VALUES (1, true);

GRANT SELECT, INSERT, DELETE, UPDATE (used_at) ON token TO berite_api;
GRANT SELECT, UPDATE (active, used_at) ON shared_token TO berite_api;

-- The name that says whether two scans, repositories or findings are of one thing, whoever may add it. asset is a scan's
-- path, a repository's URL or a finding's asset; web: it is a web app. Null: it never counts as known.
CREATE FUNCTION asset_owner(asset text, web boolean) RETURNS text LANGUAGE sql IMMUTABLE PARALLEL SAFE
RETURN CASE
    WHEN asset LIKE '/%' OR asset LIKE 'sbom://%' THEN asset -- a folder or a product, letter by letter
    WHEN web THEN substring(lower(asset) FROM '^https?://[^/]+')
    WHEN asset LIKE 'https://%' THEN regexp_replace(lower(regexp_replace(asset, '[@#].*$', '')), '(\.git)?/*$', '') -- without branch or pull request
    WHEN asset !~ '[:/@]' THEN 'cloud:' || asset -- an image always has a tag or a digest
    WHEN asset ~ '^sha256:' THEN NULL -- a bare image number names nothing
    ELSE 'image:' || regexp_replace(regexp_replace(regexp_replace(lower(asset), '@.*$', ''), ':[^/]*$', ''), '^(docker\.io/)?(library/)?', '')
END;
CREATE INDEX scan_asset_owner ON scan (asset_owner(path, target IS NOT NULL));
CREATE INDEX repo_asset_owner ON repo (asset_owner(url, false));
