-- The face-level reply journal: the exact command reply a face answered,
-- so a redelivery of the same envelope replays it verbatim (ADR-0016).
-- NULL for commands with no recorded reply (HTTP-executed commands, create
-- commands whose idempotence lives in the environments table, or a crash in
-- the narrow window between the operation's completion and the reply
-- record) — the face then reconstructs a semantically equal reply from the
-- stored result.
ALTER TABLE commands ADD COLUMN reply jsonb;
