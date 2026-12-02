-- Crash reconciliation: an in_progress command past its lease lost its
-- executor. The outcome is honestly unknown — the command may or may not
-- have run — so it becomes a terminal failure (never re-run: re-running
-- could double the effect); a caller that wants to retry issues a new
-- command id.
UPDATE commands
SET status = 'failed_terminal', error = $2, updated_at = now()
WHERE command_id = $1 AND status = 'in_progress' AND lease_until < now()
RETURNING command_id
