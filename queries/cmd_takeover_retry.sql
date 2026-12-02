-- A transient failure is retryable: the redelivery takes the command over
-- and re-runs it. Exactly one concurrent redelivery wins.
UPDATE commands
SET status = 'in_progress', error = NULL, updated_at = now(),
    lease_until = now() + make_interval(secs => $2)
WHERE command_id = $1 AND status = 'failed_transient'
RETURNING command_id
