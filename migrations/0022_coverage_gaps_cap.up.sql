-- A hostile tree could store one coverage gap per file, and the API reads the row whole. Rows over the worker's new
-- 64 KiB budget keep their whole-scan (".") gaps; the per-file ones fold into one counted "." gap per check.
UPDATE scan SET coverage_gaps = (
    SELECT coalesce(jsonb_agg(x ORDER BY n) FILTER (WHERE x->>'file' = '.'), '[]')
        || coalesce((SELECT jsonb_agg(jsonb_build_object('file', '.', 'check', c, 'ecosystem', '', 'count', total, 'examples', '[]'::jsonb,
                'reason', 'and ' || files || ' more files with gaps like the ones listed: Berite does not list them all, to keep the scan small',
                'fix', '') ORDER BY c)
            FROM (SELECT y->>'check' c, sum((y->>'count')::int) total, count(*) files
                FROM jsonb_array_elements(coverage_gaps) y WHERE y->>'file' IS DISTINCT FROM '.' GROUP BY 1) f), '[]')
    FROM jsonb_array_elements(coverage_gaps) WITH ORDINALITY a(x, n))
WHERE octet_length(coverage_gaps::text) > 65536;
