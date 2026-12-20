-- The api only asks: it may set finding_id, action, model and scan_id, never the worker's result, the token counts
-- or the time the monthly AI token cap sums, and no row may hold a negative count that would lower that sum.
REVOKE INSERT ON ai_result FROM berite_api;
GRANT INSERT (finding_id, action, model, scan_id) ON ai_result TO berite_api;
UPDATE ai_result SET prompt_tokens = greatest(prompt_tokens, 0), completion_tokens = greatest(completion_tokens, 0),
    created_at = least(created_at, now())
    WHERE prompt_tokens < 0 OR completion_tokens < 0 OR created_at > now();
ALTER TABLE ai_result ADD CONSTRAINT ai_result_tokens CHECK (prompt_tokens >= 0 AND completion_tokens >= 0);
