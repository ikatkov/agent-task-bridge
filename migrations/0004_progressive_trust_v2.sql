-- Agent Task Bridge v2.3: Align Progressive Trust to the 4-step ladder
-- (always_ask, wait_then_act, accept_most, autonomous), selectable wait windows
-- (300s / 900s / 43200s), optimistic revision tracking, and per-task approval provenance.
-- Additive migration: preserves all existing agents, invites, tasks, and audit_log rows.

ALTER TABLE agents ADD COLUMN trust_level TEXT NOT NULL DEFAULT 'autonomous'
  CHECK(trust_level IN ('always_ask', 'wait_then_act', 'accept_most', 'autonomous'));
ALTER TABLE agents ADD COLUMN trust_window_seconds INTEGER NOT NULL DEFAULT 300
  CHECK(trust_window_seconds IN (300, 900, 43200));
ALTER TABLE agents ADD COLUMN trust_revision INTEGER NOT NULL DEFAULT 0
  CHECK(trust_revision >= 0);

ALTER TABLE invites ADD COLUMN trust_level TEXT NOT NULL DEFAULT 'autonomous'
  CHECK(trust_level IN ('always_ask', 'wait_then_act', 'accept_most', 'autonomous'));
ALTER TABLE invites ADD COLUMN trust_window_seconds INTEGER NOT NULL DEFAULT 300
  CHECK(trust_window_seconds IN (300, 900, 43200));

ALTER TABLE tasks ADD COLUMN trust_approved_by TEXT
  CHECK(trust_approved_by IS NULL OR trust_approved_by IN ('human', 'wait_then_act', 'accept_most', 'autonomous'));

UPDATE agents SET trust_level = CASE trust_mode
  WHEN 'ask_first' THEN 'always_ask'
  WHEN 'wait_then_act' THEN 'wait_then_act'
  WHEN 'act_and_report' THEN 'accept_most'
  ELSE 'autonomous'
END;

UPDATE invites SET trust_level = CASE trust_mode
  WHEN 'ask_first' THEN 'always_ask'
  WHEN 'wait_then_act' THEN 'wait_then_act'
  WHEN 'act_and_report' THEN 'accept_most'
  ELSE 'autonomous'
END;
