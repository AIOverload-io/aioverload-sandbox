-- The creation failed after the row was claimed: the failure is recorded
-- and the next redelivery may take over and retry.
UPDATE environments
SET status = 'failed', error = $2, updated_at = now()
WHERE env_id = $1 AND status = 'creating'
RETURNING env_id
