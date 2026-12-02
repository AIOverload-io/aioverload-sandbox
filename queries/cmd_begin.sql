-- First writer wins: exactly one concurrent begin claims the command id.
-- The inserter executes; everyone else reads the existing row.
INSERT INTO commands (command_id, env_id, kind, request_hash, status, lease_until)
VALUES ($1, $2, $3, $4, 'in_progress', now() + make_interval(secs => $5))
ON CONFLICT (command_id) DO NOTHING
RETURNING command_id
