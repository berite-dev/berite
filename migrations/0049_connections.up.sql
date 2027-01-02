-- Saved connections to other servers. Deleted ones stay as rows: the log refers to them.
CREATE TABLE connection (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind          text NOT NULL, -- internal/connect/kinds.go has the list
    name          text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    team_id       bigint REFERENCES team (id),    -- null: of no team, for Admins only
    account_id    bigint REFERENCES account (id), -- what its webhooks act as; null: none yet
    settings      jsonb NOT NULL CHECK (jsonb_typeof(settings) = 'object' AND octet_length(settings::text) <= 262144),
    test_asked_at timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    deleted_at    timestamptz
);
-- pg_c_utf8: see account_name
CREATE UNIQUE INDEX connection_name ON connection (lower(name COLLATE pg_c_utf8)) WHERE deleted_at IS NULL;

-- The lock of a connection: its settings and its login, locked for the worker. The api writes it and can't read it.
-- No index and no constraint may ever put sealed into an error's text.
CREATE TABLE connection_login (
    connection_id bigint PRIMARY KEY REFERENCES connection (id),
    sealed        bytea NOT NULL CHECK (octet_length(sealed) <= 262144),
    key_name      text NOT NULL,     -- of the key that opens it
    login_set     boolean NOT NULL,  -- for the app only; the worker looks into the lock
    saved_at      timestamptz NOT NULL DEFAULT now()
);

-- What the api itself needs to check a connection's webhooks.
CREATE TABLE connection_hook (
    connection_id bigint PRIMARY KEY REFERENCES connection (id),
    hash          bytea CHECK (octet_length(hash) = 32), -- the server sends the token itself (GitLab): its SHA-256 is enough
    secret        text,                                  -- the server signs with it (GitHub, Gitea, Forgejo)
    CHECK (num_nonnulls(hash, secret) = 1)
);

-- What the worker found out about a login. It counts only for the login saved at saved_at; null: there was none.
CREATE TABLE connection_state (
    connection_id bigint PRIMARY KEY REFERENCES connection (id),
    saved_at      timestamptz,
    checked_at    timestamptz NOT NULL DEFAULT now(),
    -- never the other server's own text. changed: the row isn't what was locked, so the worker doesn't use it. lost: its
    -- key is gone, and `worker --new-key` deleted the login
    answer        text NOT NULL CHECK (answer IN ('works', 'refused', 'untrusted', 'unreachable', 'changed', 'lost'))
);

-- The public half of BERITE_CONNECTION_KEY, which the worker adds. The newest row counts; without a key it has none.
CREATE TABLE connection_key (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name     text NOT NULL,
    public   bytea CHECK (octet_length(public) = 32),
    added_at timestamptz NOT NULL DEFAULT now()
);

-- Addresses the worker has reported in the log, so it reports only new ones. Being here allows nothing.
CREATE TABLE known_address (
    address     text PRIMARY KEY,
    reported_at timestamptz NOT NULL DEFAULT now(),
    told_at     timestamptz -- null: the chat doesn't know it yet
);

-- Logins the worker took over from .env, such as env:gitlab. The row outlives its connection, so a restart doesn't bring
-- a deleted one back.
CREATE TABLE env_takeover (
    name          text PRIMARY KEY,
    connection_id bigint NOT NULL REFERENCES connection (id),
    address       text NOT NULL,  -- its address then: the webhook secret in .env speaks for no other server
    lines         jsonb NOT NULL, -- setting: keyed hash of its value, which shows a later change
    key_name      text NOT NULL,  -- of the key in those hashes
    taken_at      timestamptz NOT NULL DEFAULT now()
);

-- What the worker does with the .env lines of a kind since its last start, for the api, which never sees their logins.
CREATE TABLE env_state (
    kind     text PRIMARY KEY,
    used     boolean NOT NULL, -- this kind works from .env, also without a line there (github.com, gitlab.com)
    -- null: no line there. env: used as ever, there is no key. refused: used, because it can't be saved, and reason says
    -- why. taken: saved as a connection, and not used any more. changed: the same, and a line has changed since
    state    text CHECK (state IN ('env', 'refused', 'taken', 'changed')),
    reason   text,
    settings text[] NOT NULL -- the names of those lines
);

-- The connection whose login and webhook a repository uses; null: the server in .env. It stays when the connection is
-- deleted, so a scan can say what is missing. The worker fills it in for the repositories that are there already.
ALTER TABLE repo ADD COLUMN connection_id bigint REFERENCES connection (id);

-- Which webhook address a delivery came to: a connection's number, 0 = an old one. Two servers don't share their ids.
ALTER TABLE hook_delivery ADD COLUMN connection_id bigint NOT NULL DEFAULT 0,
    DROP CONSTRAINT hook_delivery_provider_delivery_key,
    DROP CONSTRAINT hook_delivery_provider_body_sha256_key,
    ADD UNIQUE (provider, connection_id, delivery),
    ADD UNIQUE (provider, connection_id, body_sha256);

INSERT INTO connection (kind, name, settings) VALUES
    ('github', 'github.com', '{"address": "https://github.com"}'),
    ('gitlab', 'gitlab.com', '{"address": "https://gitlab.com", "ca": ""}');

GRANT SELECT, INSERT, UPDATE (name, settings, test_asked_at, deleted_at) ON connection TO berite_api;
GRANT SELECT (connection_id, key_name, login_set, saved_at), INSERT, UPDATE (sealed, key_name, login_set, saved_at), DELETE
    ON connection_login TO berite_api; -- never SELECT on sealed or on the whole table
GRANT SELECT, INSERT, UPDATE, DELETE ON connection_hook TO berite_api;
GRANT SELECT ON connection_state, connection_key, known_address, env_takeover, env_state TO berite_api;
GRANT SELECT, INSERT ON connection, connection_key, known_address, env_takeover TO berite_worker;
GRANT UPDATE (told_at) ON known_address TO berite_worker;
GRANT UPDATE (lines, key_name) ON env_takeover TO berite_worker; -- a new key needs new hashes
GRANT SELECT, INSERT, UPDATE, DELETE ON connection_login, connection_state TO berite_worker;
GRANT INSERT ON connection_hook TO berite_worker;
GRANT UPDATE (connection_id) ON repo TO berite_api, berite_worker;
GRANT SELECT, INSERT, UPDATE ON env_state TO berite_worker;
