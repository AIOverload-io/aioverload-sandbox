-- The environment is gone (destroyed, or a replay found it vanished from
-- the engine): the get-or-create row goes with it, so a later create of the
-- same id starts fresh. Command rows stay — the journal is history.
DELETE FROM environments
WHERE env_id = $1
RETURNING env_id
