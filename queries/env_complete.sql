-- The creation succeeded: the record the API returned is stored for replay.
-- Only the in-flight creation may complete (a deleted or reconciled row
-- refuses the write, honestly).
UPDATE environments
SET status = 'ready', record = $2, error = NULL, updated_at = now()
WHERE env_id = $1 AND status = 'creating'
RETURNING env_id
