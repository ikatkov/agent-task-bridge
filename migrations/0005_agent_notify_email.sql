-- Agent Task Bridge v2.4: Optional agent wakeup notification email and cooldown state.
-- Additive migration: preserves all existing agents, invites, tasks, and audit_log rows.

ALTER TABLE agents ADD COLUMN notify_email TEXT;
ALTER TABLE agents ADD COLUMN last_notified_at INTEGER;
