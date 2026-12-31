-- Agent Task Bridge v2.2: Progressive Trust policy columns and trust_action_id linkage.
-- Additive migration: preserves all existing agents, invites, tasks, and audit_log rows.
-- Existing agents default to trust_mode='auto', ceiling_rung='auto', allow_local_ingress=0
-- so pre-existing reachability and delivery behavior remain strictly unchanged.

ALTER TABLE agents ADD COLUMN trust_mode TEXT NOT NULL DEFAULT 'auto'
  CHECK(trust_mode IN ('ask_first', 'wait_then_act', 'act_and_report', 'auto'));
ALTER TABLE agents ADD COLUMN ceiling_rung TEXT NOT NULL DEFAULT 'auto'
  CHECK(ceiling_rung IN ('forbid', 'ask_first', 'wait_then_act', 'act_and_report', 'auto'));
ALTER TABLE agents ADD COLUMN allow_local_ingress INTEGER NOT NULL DEFAULT 0
  CHECK(allow_local_ingress IN (0, 1));

ALTER TABLE invites ADD COLUMN trust_mode TEXT NOT NULL DEFAULT 'auto'
  CHECK(trust_mode IN ('ask_first', 'wait_then_act', 'act_and_report', 'auto'));
ALTER TABLE invites ADD COLUMN ceiling_rung TEXT NOT NULL DEFAULT 'auto'
  CHECK(ceiling_rung IN ('forbid', 'ask_first', 'wait_then_act', 'act_and_report', 'auto'));
ALTER TABLE invites ADD COLUMN allow_local_ingress INTEGER NOT NULL DEFAULT 0
  CHECK(allow_local_ingress IN (0, 1));

ALTER TABLE tasks ADD COLUMN trust_action_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS tasks_trust_action
  ON tasks(trust_action_id) WHERE trust_action_id IS NOT NULL;
