-- D38, DAST: a scan of a web target (ZAP baseline + Nuclei) instead of a path, and the dast finding fields.
ALTER TABLE scan ADD COLUMN target text; -- normalised target URL of a dast scan (path holds the same value, it is the asset); NULL = a path scan

ALTER TABLE finding
    ADD COLUMN url       text, -- dast: the URL the issue was seen on (one example of its path template)
    ADD COLUMN method    text, -- dast: HTTP method; NULL when the tool does not say
    ADD COLUMN parameter text, -- dast: query/form parameter or header name; NULL = the whole response
    ADD COLUMN evidence  text CHECK (char_length(evidence) <= 500); -- dast: redacted excerpt from the response
