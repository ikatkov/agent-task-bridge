-- Agent Task Bridge v2: unified 3-table schema (agents, invites, tasks).
-- Drops legacy v1 tables (confirmed empty before migration).

DROP TABLE IF EXISTS tasks;
DROP TABLE IF EXISTS registered_agents;
DROP TABLE IF EXISTS pairings;
DROP TABLE IF EXISTS invites;
DROP TABLE IF EXISTS agents;

CREATE TABLE agents (
  id TEXT PRIMARY KEY,
  invite_id TEXT UNIQUE,
  name TEXT UNIQUE COLLATE NOCASE NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL CHECK(scope IN ('send', 'receive', 'exchange')),
  target_agent_id TEXT REFERENCES agents(id) ON DELETE RESTRICT,
  enrollment TEXT NOT NULL CHECK(enrollment IN ('invite', 'register', 'mint')),
  state TEXT NOT NULL CHECK(state IN ('pending', 'active', 'revoked')),
  token_hash TEXT UNIQUE,
  expires_at INTEGER,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER,
  revoked_at INTEGER,
  CHECK((scope = 'send') = (target_agent_id IS NOT NULL)),
  CHECK((state = 'revoked') = (token_hash IS NULL)),
  CHECK(state != 'pending' OR expires_at IS NOT NULL)
);

CREATE INDEX agents_state_enrollment ON agents(state, enrollment);
CREATE INDEX agents_target ON agents(target_agent_id) WHERE target_agent_id IS NOT NULL;

CREATE TABLE invites (
  id TEXT PRIMARY KEY,
  secret_hash TEXT UNIQUE NOT NULL,
  scope TEXT NOT NULL CHECK(scope IN ('send', 'receive', 'exchange')),
  target_agent_id TEXT REFERENCES agents(id) ON DELETE RESTRICT,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  CHECK((scope = 'send') = (target_agent_id IS NOT NULL))
);

CREATE INDEX invites_expires ON invites(expires_at);
CREATE INDEX invites_target ON invites(target_agent_id) WHERE target_agent_id IS NOT NULL;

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
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'claimed', 'done', 'failed', 'cancelled')),
  result TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3 CHECK(max_attempts BETWEEN 1 AND 10),
  lease_until REAL,
  not_before REAL,
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL,
  UNIQUE(sender_id, key)
);

CREATE INDEX tasks_queue ON tasks(recipient_id, status, created_at);
CREATE INDEX tasks_sender_open ON tasks(sender_id, status, created_at);
CREATE INDEX tasks_thread ON tasks(thread_id, created_at) WHERE thread_id IS NOT NULL;
