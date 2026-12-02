-- The envelope-level view of a command, for the messaging face: the
-- targeted environment, the status, the stored result and error, the
-- recorded reply, and lease freshness by the database clock.
SELECT
    env_id,
    status,
    result,
    error,
    reply,
    (lease_until > now()) AS lease_fresh
FROM commands
WHERE command_id = $1
