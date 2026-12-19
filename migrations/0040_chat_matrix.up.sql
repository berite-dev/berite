-- Matrix: the worker reads commands through its sync loop, so it records them; and where that loop is.
ALTER TABLE hook_delivery DROP CONSTRAINT hook_delivery_provider_check,
    ADD CONSTRAINT hook_delivery_provider_check CHECK (provider IN ('github', 'gitlab', 'gitea', 'mattermost', 'zulip', 'matrix'));
ALTER TABLE chat_state ADD COLUMN alert_room boolean,   -- the worker has BERITE_CHAT_ALERT_CHANNEL (Matrix alerts need a room)
    ADD COLUMN sync_since text,                         -- the last next_batch handled
    ADD COLUMN sync_at timestamptz,                     -- the last sync that answered 200
    ADD COLUMN sync_error text,                         -- a class: chat_auth, chat_unreachable, chat_cert, chat_error, chat_rejected, chat_encrypted, chat_not_joined
    ADD COLUMN sync_message text;                       -- the homeserver's words, <= 300 characters, token hidden
-- DELETE: hookQueue prunes deliveries older than its window, in the worker as in the api
GRANT SELECT, INSERT, DELETE ON hook_delivery TO berite_worker;
