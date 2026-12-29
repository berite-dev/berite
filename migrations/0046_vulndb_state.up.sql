-- How old the vulnerability data is and may be. Only the worker can read its folder, so it writes both for the api.
CREATE TABLE vulndb_state (
    id              smallint PRIMARY KEY CHECK (id = 1),
    data_at         timestamptz,    -- the last complete dbupdate; null = not known
    max_age_seconds bigint NOT NULL -- BERITE_VULNDB_MAX_AGE: scans fail once the data is older
);
GRANT SELECT ON vulndb_state TO berite_api;
GRANT SELECT, INSERT, UPDATE ON vulndb_state TO berite_worker;
