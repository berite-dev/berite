-- A web app finding is one per origin, so it is stored on the origin's root. Findings older scans of a path stored
-- under that path move there; left there, no later scan could fix them.
UPDATE finding SET asset = substring(asset from '^https?://[^/]+') || '/'
    WHERE kind = 'dast' AND asset ~ '^https?://[^/]+/.';
