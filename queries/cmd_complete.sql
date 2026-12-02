-- The command ran: its result is stored for verbatim replay. Only an
-- in-flight command may complete — a row reconciled while the executor was
-- still running refuses the write, and the executor reports it honestly.
UPDATE commands
SET status = 'completed', result = $2, error = NULL, updated_at = now()
WHERE command_id = $1 AND status = 'in_progress'
RETURNING command_id
