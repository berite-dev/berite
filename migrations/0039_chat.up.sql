-- ChatOps: chat commands are remembered like forge webhooks (replays), and the worker's view of chat alerts.
ALTER TABLE hook_delivery DROP CONSTRAINT hook_delivery_provider_check,
    ADD CONSTRAINT hook_delivery_provider_check CHECK (provider IN ('github', 'gitlab', 'gitea', 'mattermost', 'zulip'));
CREATE TABLE chat_state (
    id           smallint PRIMARY KEY CHECK (id = 1),
    token_set    boolean NOT NULL,      -- the worker has BERITE_CHAT_ALERT_TOKEN
    last_scan_id bigint,
    last_status  text CHECK (last_status IN ('sent', 'failed')),
    last_error   text,                  -- a class: chat_auth, chat_rejected, chat_cert, chat_unreachable, chat_error
    last_message text,                  -- the chat server's own words, <= 300 characters, token hidden
    last_at      timestamptz,
    updated_at   timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON chat_state TO berite_api;
GRANT SELECT, INSERT, UPDATE ON chat_state TO berite_worker;
