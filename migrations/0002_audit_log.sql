-- Agent Task Bridge v2.1: append-only audit_log table and tasks(created_at) index.
-- Additive migration: preserves all existing agents, invites, and tasks.

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  actor_type TEXT NOT NULL CHECK(actor_type IN ('admin', 'agent', 'invite', 'registration', 'system')),
  actor_id TEXT,
  actor_label TEXT,
  event TEXT NOT NULL,
  subject_type TEXT CHECK(subject_type IN ('agent', 'invite', 'task')),
  subject_id TEXT,
  subject_label TEXT,
  detail TEXT CHECK(detail IS NULL OR (json_valid(detail) AND length(detail) <= 1024)),
  ip TEXT
);

CREATE INDEX IF NOT EXISTS audit_subject ON audit_log(subject_id, id);
CREATE INDEX IF NOT EXISTS tasks_created ON tasks(created_at DESC);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_no_early_delete BEFORE DELETE ON audit_log
WHEN OLD.at > unixepoch() - 180 * 86400
BEGIN
  SELECT RAISE(ABORT, 'audit retention');
END;
