-- D44, D39-02 residual: webhook deliveries already answered, so a captured delivery replayed after its scan finished
-- does not queue another scan. Keyed by the provider's delivery id (X-GitHub-Delivery, X-Gitlab-Event-UUID) and by the
-- body's SHA-256: the headers are not signed, the GitHub body is. Rows older than 30 days are deleted by the api.
CREATE TABLE hook_delivery (
    provider    text NOT NULL CHECK (provider IN ('github', 'gitlab')),
    delivery    text CHECK (length(delivery) BETWEEN 1 AND 200), -- NULL: the request had none
    body_sha256 bytea NOT NULL CHECK (length(body_sha256) = 32),
    scan_id     bigint NOT NULL,                                -- the scan the first delivery answered with
    received_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider, delivery),
    UNIQUE (provider, body_sha256)
);
CREATE INDEX hook_delivery_received_at ON hook_delivery (received_at);

GRANT SELECT, INSERT, DELETE ON hook_delivery TO berite_api; -- webhooks: look up, record, prune
