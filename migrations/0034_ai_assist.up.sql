-- AI assist: one row per request to the model for a finding (explain, fix or triage). It never changes the finding.
-- No prompt text is kept: its sha256, the tokens and the time are the audit trail and the monthly token cap's count.
CREATE TABLE ai_result (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    finding_id        bigint NOT NULL REFERENCES finding (id) ON DELETE CASCADE,
    action            text NOT NULL CHECK (action IN ('explain', 'fix', 'triage')),
    status            text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'done', 'failed')),
    model             text NOT NULL,
    scan_id           bigint NOT NULL, -- the finding's last_seen_scan_id when asked: a later scan may have changed its code
    output            text,            -- explain, fix: plain text; triage: {"verdict","reason"}
    error             text,            -- failed: a short class (timeout, unreachable, endpoint_error, invalid_answer, cap_reached, …)
    prompt_tokens     bigint,
    completion_tokens bigint,
    duration_ms       integer,
    prompt_sha256     text,
    created_at        timestamptz NOT NULL DEFAULT now(),
    finished_at       timestamptz
);
-- the latest row per finding and action (GET /v1/findings/{id}/ai), and one pending request at a time per pair
CREATE INDEX ai_result_finding ON ai_result (finding_id, action, id DESC);
CREATE UNIQUE INDEX ai_result_one_pending ON ai_result (finding_id, action) WHERE status = 'pending';
-- the month's token sum for the cap
CREATE INDEX ai_result_created ON ai_result (created_at);
GRANT SELECT, INSERT ON ai_result TO berite_api;            -- POST and GET /v1/findings/{id}/ai
GRANT SELECT, UPDATE ON ai_result TO berite_worker;         -- the result, the cap's sum, the stale sweep
