-- The command row, with lease freshness decided by the database clock.
SELECT
    env_id,
    kind,
    request_hash,
    status,
    result,
    error,
    (lease_until > now()) AS lease_fresh
FROM commands
WHERE command_id = $1
