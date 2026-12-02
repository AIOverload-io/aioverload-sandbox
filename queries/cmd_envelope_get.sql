-- The envelope-level view of a command, for the messaging face: the status,
-- the stored result and error, the recorded reply, and lease freshness by
-- the database clock.
SELECT
    status,
    result,
    error,
    reply,
    (lease_until > now()) AS lease_fresh
FROM commands
WHERE command_id = $1
