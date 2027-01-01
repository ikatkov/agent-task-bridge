-- AgentBus v3 — Greenfield UUID-first schema.
-- Decouples immutable principal `id` (UUIDv4) from optional operator-verified
-- `alias` (unique while non-revoked) and non-unique display `name`.

DROP TRIGGER IF EXISTS audit_no_update;
DROP TRIGGER IF EXISTS audit_no_early_delete;
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS tasks;
DROP TABLE IF EXISTS invites;
DROP TABLE IF EXISTS agents;

CREATE TABLE agents (
  id TEXT PRIMARY KEY,
  alias TEXT CHECK(alias IS NULL OR alias = lower(alias)),
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL CHECK(scope IN ('send', 'receive', 'exchange')),
  target_agent_id TEXT REFERENCES agents(id) ON DELETE RESTRICT,
  trust_level TEXT NOT NULL DEFAULT 'autonomous'
    CHECK(trust_level IN ('always_ask', 'wait_then_act', 'accept_most', 'autonomous')),
  trust_window_seconds INTEGER NOT NULL DEFAULT 43200
    CHECK(trust_window_seconds IN (300, 900, 43200)),
  trust_revision INTEGER NOT NULL DEFAULT 0 CHECK(trust_revision >= 0),
  enrollment TEXT NOT NULL CHECK(enrollment IN ('invite', 'mint')),
  state TEXT NOT NULL CHECK(state IN ('pending', 'active', 'revoked')),
  token_hash TEXT UNIQUE,
  cred_epoch INTEGER NOT NULL DEFAULT 1 CHECK(cred_epoch >= 1),
  invite_id TEXT UNIQUE,
  notify_email TEXT,
  last_notified_at INTEGER,
  expires_at INTEGER,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER,
  revoked_at INTEGER,
  CHECK((scope = 'send') = (target_agent_id IS NOT NULL)),
  CHECK((state = 'revoked') = (token_hash IS NULL)),
  CHECK(state != 'pending' OR expires_at IS NOT NULL)
);

CREATE UNIQUE INDEX agents_live_alias
  ON agents(alias) WHERE alias IS NOT NULL AND state != 'revoked';
CREATE INDEX agents_state ON agents(state, expires_at);
CREATE INDEX agents_target ON agents(target_agent_id) WHERE target_agent_id IS NOT NULL;

CREATE TABLE invites (
  id TEXT PRIMARY KEY,
  secret_hash TEXT UNIQUE NOT NULL,
  alias TEXT CHECK(alias IS NULL OR alias = lower(alias)),
  scope TEXT NOT NULL CHECK(scope IN ('send', 'receive', 'exchange')),
  target_agent_id TEXT REFERENCES agents(id) ON DELETE RESTRICT,
  trust_level TEXT NOT NULL DEFAULT 'autonomous'
    CHECK(trust_level IN ('always_ask', 'wait_then_act', 'accept_most', 'autonomous')),
  trust_window_seconds INTEGER NOT NULL DEFAULT 43200
    CHECK(trust_window_seconds IN (300, 900, 43200)),
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  CHECK((scope = 'send') = (target_agent_id IS NOT NULL))
);

CREATE UNIQUE INDEX invites_live_alias
  ON invites(alias) WHERE alias IS NOT NULL;
CREATE INDEX invites_expires ON invites(expires_at);

CREATE TABLE tasks (
  id TEXT PRIMARY KEY,
  key TEXT,
  thread_id TEXT,
  sender_id TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
  sender_name TEXT NOT NULL,
  recipient_id TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
  recipient_name TEXT NOT NULL,
  kind TEXT NOT NULL,
  payload TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN ('pending', 'claimed', 'done', 'failed', 'cancelled')),
  result TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3 CHECK(max_attempts BETWEEN 1 AND 10),
  lease_until REAL,
  not_before REAL,
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL,
  trust_action_id TEXT,
  trust_approved_by TEXT
    CHECK(trust_approved_by IS NULL OR trust_approved_by IN ('human', 'wait_then_act', 'accept_most', 'autonomous')),
  nudge_status TEXT,
  nudge_at INTEGER,
  nudge_email_id TEXT,
  reply_nudge_status TEXT,
  reply_nudge_at INTEGER,
  reply_nudge_email_id TEXT
);

CREATE UNIQUE INDEX tasks_sender_key ON tasks(sender_id, key) WHERE key IS NOT NULL;
CREATE UNIQUE INDEX tasks_trust_action ON tasks(trust_action_id) WHERE trust_action_id IS NOT NULL;
CREATE INDEX tasks_recipient_poll ON tasks(recipient_id, status, attempts, created_at);
CREATE INDEX tasks_sender_rate ON tasks(sender_id, created_at);
CREATE INDEX tasks_thread ON tasks(thread_id) WHERE thread_id IS NOT NULL;
CREATE INDEX tasks_status_updated ON tasks(status, updated_at);
CREATE INDEX tasks_created_desc ON tasks(created_at DESC);
CREATE INDEX tasks_nudge_email_id ON tasks(nudge_email_id) WHERE nudge_email_id IS NOT NULL;
CREATE INDEX tasks_reply_nudge_email_id ON tasks(reply_nudge_email_id) WHERE reply_nudge_email_id IS NOT NULL;

CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  actor_type TEXT NOT NULL CHECK(actor_type IN ('admin', 'agent', 'invite', 'system')),
  actor_id TEXT,
  actor_label TEXT,
  event TEXT NOT NULL,
  subject_type TEXT CHECK(subject_type IN ('agent', 'invite', 'task')),
  subject_id TEXT,
  subject_label TEXT,
  detail TEXT CHECK(detail IS NULL OR (json_valid(detail) AND length(detail) <= 1024)),
  ip TEXT
);

CREATE INDEX audit_subject ON audit_log(subject_id, id);
CREATE INDEX audit_at ON audit_log(at);

CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
BEGIN
  SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER audit_no_early_delete BEFORE DELETE ON audit_log
WHEN OLD.at > unixepoch() - 180 * 86400
BEGIN
  SELECT RAISE(ABORT, 'audit retention');
END;
