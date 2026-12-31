-- People with a name and a password. An account is switched off, never deleted: the log refers to it.
CREATE TABLE account (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name         text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    admin        boolean NOT NULL DEFAULT false,
    active       boolean NOT NULL DEFAULT true,
    ci           boolean NOT NULL DEFAULT false, -- for scripts: tokens only, no password, never an Admin
    password     text,                           -- pbkdf2-sha256$rounds$salt$hash; null until its link was used
    last_sign_in timestamptz,
    unlocked_at  timestamptz,                    -- `berite admin <name>`: the api forgets wrong passwords from before
    created_at   timestamptz NOT NULL DEFAULT now(),
    CHECK (NOT ci OR (NOT admin AND password IS NULL))
);
-- pg_c_utf8 also folds letters such as Ş: compose's database has the C locale, whose lower() knows only A to Z
CREATE UNIQUE INDEX account_name ON account (lower(name COLLATE pg_c_utf8));

-- Cookies and links are stored as SHA-256 only: a copy of the database signs nobody in.
CREATE TABLE session (
    hash       bytea PRIMARY KEY CHECK (octet_length(hash) = 32),
    account_id bigint NOT NULL REFERENCES account (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    used_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX session_account ON session (account_id);

-- A browser that signed in before: its wrong passwords count apart from those of strangers.
CREATE TABLE known_browser (
    hash       bytea PRIMARY KEY CHECK (octet_length(hash) = 32),
    account_id bigint NOT NULL REFERENCES account (id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);

-- One-time links to choose a password. One per account: a new one ends the old one.
CREATE TABLE link (
    account_id bigint PRIMARY KEY REFERENCES account (id) ON DELETE CASCADE,
    hash       bytea NOT NULL UNIQUE CHECK (octet_length(hash) = 32),
    expires_at timestamptz NOT NULL
);

-- A role belongs to a person in a team, Admin to the person. Until teams can be made, everybody is in this one (id 1).
CREATE TABLE team (
    id   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64)
);
CREATE UNIQUE INDEX team_name ON team (lower(name COLLATE pg_c_utf8));
INSERT INTO team (name) VALUES ('Everyone');

CREATE TABLE membership (
    account_id bigint NOT NULL REFERENCES account (id) ON DELETE CASCADE,
    team_id    bigint NOT NULL REFERENCES team (id) ON DELETE CASCADE,
    role       text NOT NULL CHECK (role IN ('lead', 'member', 'viewer')),
    PRIMARY KEY (account_id, team_id)
);

-- Who did what. The runtime roles only add lines, with the database's own time.
CREATE TABLE audit (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at         timestamptz NOT NULL DEFAULT now(),
    account_id bigint REFERENCES account (id), -- null: the server, a webhook, the chat, or nobody signed in
    who        text NOT NULL,                  -- the name at that time
    via        text NOT NULL,
    action     text NOT NULL,
    thing      text NOT NULL,
    detail     jsonb NOT NULL DEFAULT '{}'
);

-- The only way to remove lines: those over a year old.
CREATE FUNCTION audit_prune() RETURNS bigint LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
BEGIN ATOMIC
    WITH d AS (DELETE FROM audit WHERE at < now() - interval '365 days' RETURNING 1) SELECT count(*) FROM d;
END;
REVOKE ALL ON FUNCTION audit_prune() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit_prune() TO berite_worker;

GRANT SELECT, INSERT, UPDATE ON account TO berite_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON session, known_browser, link, team, membership TO berite_api;
GRANT SELECT, INSERT (account_id, who, via, action, thing, detail) ON audit TO berite_api;
GRANT SELECT (id, name, admin, active, ci) ON account TO berite_worker; -- never the password's hash
GRANT SELECT ON team, membership TO berite_worker;
GRANT INSERT (account_id, who, via, action, thing, detail) ON audit TO berite_worker;
