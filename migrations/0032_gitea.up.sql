-- Gitea: a third Git provider for registered repos, the worker's token report and remembered webhook deliveries.
ALTER TABLE repo DROP CONSTRAINT repo_provider_check,
    ADD CONSTRAINT repo_provider_check CHECK (provider IN ('github', 'gitlab', 'gitea'));
ALTER TABLE git_provider DROP CONSTRAINT git_provider_name_check,
    ADD CONSTRAINT git_provider_name_check CHECK (name IN ('github', 'gitlab', 'gitea'));
ALTER TABLE hook_delivery DROP CONSTRAINT hook_delivery_provider_check,
    ADD CONSTRAINT hook_delivery_provider_check CHECK (provider IN ('github', 'gitlab', 'gitea'));
