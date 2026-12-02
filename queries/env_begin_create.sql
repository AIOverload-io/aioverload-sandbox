-- First writer wins: exactly one concurrent begin inserts the creation row.
-- The inserter owns the creation; everyone else reads the existing row.
INSERT INTO environments (env_id, owner_id, manifest, manifest_hash, status, lease_until)
VALUES ($1, $2, $3, $4, 'creating', now() + make_interval(secs => $5))
ON CONFLICT (env_id) DO NOTHING
RETURNING env_id
