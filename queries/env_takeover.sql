-- Atomic takeover of a retryable creation: a failed one, or one whose
-- creator crashed (creating past its lease). Exactly one concurrent
-- redelivery wins; the conditional update is the decision.
UPDATE environments
SET status = 'creating', error = NULL, updated_at = now(),
    lease_until = now() + make_interval(secs => $2)
WHERE env_id = $1
  AND (status = 'failed' OR (status = 'creating' AND lease_until < now()))
RETURNING env_id
