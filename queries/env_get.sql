-- The creation row, with lease freshness decided by the database clock (one
-- clock for every replica).
SELECT
    owner_id,
    manifest_hash,
    status,
    record,
    error,
    (lease_until > now()) AS lease_fresh
FROM environments
WHERE env_id = $1
