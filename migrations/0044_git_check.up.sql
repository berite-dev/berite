-- The worker's last check of each git token, and a sign of life: the api can't see the tokens or the worker.
ALTER TABLE git_provider ADD COLUMN checked_at timestamptz, -- since the worker's start; null = not checked yet
    ADD COLUMN check_error text CHECK (check_error IN ('refused', 'unreachable')), -- null = the server knows the token
    ADD COLUMN seen_at timestamptz;                         -- the worker ran then: it writes this every 30 seconds
-- '<server> <host>' the last alert went to: after a change of the chat server it says nothing about the new one.
ALTER TABLE chat_state ADD COLUMN last_server text;
