-- Send to Taiga: one row per finding sent (or being sent), and the worker's view of Taiga.
CREATE TABLE taiga_send (
    finding_id   bigint PRIMARY KEY REFERENCES finding (id) ON DELETE CASCADE, -- once per finding
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
    project_id   bigint NOT NULL,
    project_name text NOT NULL,
    again        boolean NOT NULL DEFAULT false, -- re-check a sent one: recreate only if Taiga says 404
    issue_id     bigint,
    issue_ref    bigint, -- the number Taiga shows (#ref), per project
    url          text,
    error        text,   -- failed: a class (taiga_auth, taiga_cert, …, interrupted)
    message      text,   -- failed: Taiga's own message, ≤ 300 characters, token hidden
    requested_at timestamptz NOT NULL DEFAULT now(),
    sent_at      timestamptz,
    CHECK (status <> 'sent' OR (issue_id IS NOT NULL AND issue_ref IS NOT NULL AND url IS NOT NULL))
);
-- What the worker last saw: whether it has the token, and the projects its user may add issues to.
CREATE TABLE taiga_state (
    id           smallint PRIMARY KEY CHECK (id = 1),
    token_set    boolean NOT NULL,
    projects     jsonb NOT NULL DEFAULT '[]', -- [{"id","slug","name"}]
    refreshed_at timestamptz,
    error        text, -- the last refresh's class, null when it worked
    message      text, -- and Taiga's own message
    updated_at   timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON taiga_send TO berite_api;
GRANT INSERT (finding_id, project_id, project_name) ON taiga_send TO berite_api;
GRANT UPDATE (status, project_id, project_name, again, error, message, requested_at) ON taiga_send TO berite_api;
GRANT SELECT, UPDATE ON taiga_send TO berite_worker;
GRANT SELECT ON taiga_state TO berite_api;
GRANT SELECT, INSERT, UPDATE ON taiga_state TO berite_worker;
