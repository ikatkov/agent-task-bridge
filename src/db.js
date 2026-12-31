// Shared D1 data-access layer imported by both the API Worker and the Admin Worker.
// Every state transition uses conditional SQL or atomic db.batch() so concurrent
// callers and revocations cannot violate invariants.

import { LIMITS, randomHex, sha256Hex } from "./validation.js";

// Single reachability predicate shared identically by find_agents and post_task:
// - Recipient must be active, unexpired, and able to receive (scope != 'send').
// - Caller cannot target itself.
// - Receive-only callers match nothing.
// - Send-only callers match only their pinned target_agent_id.
// - Exchange callers: local ('register') agents can reach all active receivers;
//   external ('invite'/'mint') agents can only reach external receivers (never local shell sessions).
export const REACHABLE_PREDICATE = `
  r.state = 'active'
  AND (r.expires_at IS NULL OR r.expires_at > ?1)
  AND r.scope != 'send'
  AND r.id != ?2
  AND (
    (?3 = 'send' AND r.id = ?4)
    OR (
      ?3 = 'exchange'
      AND (?5 = 'register' OR r.enrollment != 'register')
    )
  )
`;

const OPEN_TASK_PREDICATE = `(status = 'pending' OR (status = 'claimed' AND (lease_until > ?1 OR attempts < max_attempts)))`;

export const nowSec = () => Math.floor(Date.now() / 1000);
export const nowFloat = () => Date.now() / 1000;
const iso = (t) => (t == null ? null : new Date(t * 1000).toISOString());

export function formatTask(row) {
  if (!row) return null;
  return {
    id: row.id,
    key: row.key,
    thread_id: row.thread_id,
    sender: row.sender_name,
    recipient: row.recipient_name,
    kind: row.kind,
    payload: JSON.parse(row.payload),
    status: row.status,
    result: row.result == null ? null : JSON.parse(row.result),
    attempts: row.attempts,
    max_attempts: row.max_attempts,
    lease_until: iso(row.lease_until),
    not_before: iso(row.not_before),
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
  };
}

export async function sweepExpired(db, now = nowSec()) {
  await db.batch([
    db.prepare("DELETE FROM invites WHERE expires_at <= ?1").bind(now),
    db.prepare("DELETE FROM agents WHERE state = 'pending' AND expires_at <= ?1").bind(now),
  ]);
}

// Guarded revocation helper used by Admin UI, /unregister, and maintenance cron.
// - Never-activated pending agents are hard-deleted (freeing their name; they have no task history).
// - Active agents become 'revoked' tombstones (token_hash cleared; name reserved).
// - All open tasks (pending AND live claimed) addressed to the agent are failed.
// - All pending and expired-lease claimed tasks sent by the agent are cancelled.
// - Any unclaimed invites or pending send-only agents targeting this agent are deleted.
// Optional SQL guard ensures cron-driven revocations (expired TTL / idle register) recheck their
// condition atomically inside the batch so an active/touched session can never be revoked by race.
export async function revokeAgent(db, agentId, now = nowSec(), nowF = nowFloat(), options = {}) {
  const { onlyIfExpired = false, onlyIfIdleBefore = null } = options;

  if (onlyIfExpired || onlyIfIdleBefore !== null) {
    const cond = onlyIfExpired
      ? "state = 'active' AND expires_at IS NOT NULL AND expires_at <= ?1"
      : "state = 'active' AND enrollment = 'register' AND COALESCE(last_seen_at, created_at) <= ?3";
    const updStmt = onlyIfExpired
      ? db
          .prepare(
            `UPDATE agents
             SET state = 'revoked', token_hash = NULL, revoked_at = ?1
             WHERE id = ?2 AND ${cond}
             RETURNING id, name, 'revoked' AS outcome`
          )
          .bind(now, agentId)
      : db
          .prepare(
            `UPDATE agents
             SET state = 'revoked', token_hash = NULL, revoked_at = ?1
             WHERE id = ?2 AND ${cond}
             RETURNING id, name, 'revoked' AS outcome`
          )
          .bind(now, agentId, onlyIfIdleBefore);

    const [updActive] = await db.batch([
      updStmt,
      db
        .prepare(
          `UPDATE tasks
           SET status = 'failed', result = '{"error":"recipient_revoked"}', lease_until = NULL, updated_at = ?1
           WHERE recipient_id = ?2 AND status IN ('pending', 'claimed')
             AND EXISTS (SELECT 1 FROM agents WHERE id = ?2 AND state = 'revoked')`
        )
        .bind(nowF, agentId),
      db
        .prepare(
          `UPDATE tasks
           SET status = 'cancelled', lease_until = NULL, updated_at = ?1
           WHERE sender_id = ?2 AND (status = 'pending' OR (status = 'claimed' AND lease_until <= ?1))
             AND EXISTS (SELECT 1 FROM agents WHERE id = ?2 AND state = 'revoked')`
        )
        .bind(nowF, agentId),
      db
        .prepare(
          `DELETE FROM invites
           WHERE target_agent_id = ?1
             AND EXISTS (SELECT 1 FROM agents WHERE id = ?1 AND state = 'revoked')`
        )
        .bind(agentId),
      db
        .prepare(
          `DELETE FROM agents
           WHERE state = 'pending' AND target_agent_id = ?1
             AND EXISTS (SELECT 1 FROM agents WHERE id = ?1 AND state = 'revoked')`
        )
        .bind(agentId),
    ]);
    return updActive.results?.[0] || null;
  }

  const [delPending, updActive] = await db.batch([
    db
      .prepare("DELETE FROM agents WHERE id = ?1 AND state = 'pending' RETURNING id, name, 'cancelled' AS outcome")
      .bind(agentId),
    db
      .prepare(
        `UPDATE agents
         SET state = 'revoked', token_hash = NULL, revoked_at = ?1
         WHERE id = ?2 AND state = 'active'
         RETURNING id, name, 'revoked' AS outcome`
      )
      .bind(now, agentId),
    db
      .prepare(
        `UPDATE tasks
         SET status = 'failed', result = '{"error":"recipient_revoked"}', lease_until = NULL, updated_at = ?1
         WHERE recipient_id = ?2 AND status IN ('pending', 'claimed')`
      )
      .bind(nowF, agentId),
    db
      .prepare(
        `UPDATE tasks
         SET status = 'cancelled', lease_until = NULL, updated_at = ?1
         WHERE sender_id = ?2 AND (status = 'pending' OR (status = 'claimed' AND lease_until <= ?1))`
      )
      .bind(nowF, agentId),
    db.prepare("DELETE FROM invites WHERE target_agent_id = ?1").bind(agentId),
    db.prepare("DELETE FROM agents WHERE state = 'pending' AND target_agent_id = ?1").bind(agentId),
  ]);

  return delPending.results?.[0] || updActive.results?.[0] || null;
}

export async function runMaintenanceCron(db) {
  const now = nowSec();
  const nowF = nowFloat();
  const idleCutoff = now - LIMITS.IDLE_REGISTER_REVOKE_SECONDS;
  const pendingCutoff = nowF - LIMITS.PENDING_TASK_TTL_SECONDS;
  const cancelledCutoff = nowF - LIMITS.CANCELLED_TASK_RETENTION_SECONDS;
  const retentionCutoff = nowF - LIMITS.TERMINAL_TASK_RETENTION_SECONDS;
  const tombstoneCutoff = now - LIMITS.TERMINAL_TASK_RETENTION_SECONDS;

  await sweepExpired(db, now);

  // 1. Revoke expired TTL agents (e.g. minted tokens past expires_at) and clean up their queues.
  const expiredActive = await db
    .prepare(
      `SELECT id FROM agents
       WHERE state = 'active' AND expires_at IS NOT NULL AND expires_at <= ?1
       LIMIT 50`
    )
    .bind(now)
    .all();

  for (const row of expiredActive.results || []) {
    await revokeAgent(db, row.id, now, nowF, { onlyIfExpired: true });
  }

  // 2. Revoke idle local-registered sessions older than 14 days (rechecking idle cutoff atomically).
  const idle = await db
    .prepare(
      `SELECT id FROM agents
       WHERE enrollment = 'register'
         AND state = 'active'
         AND COALESCE(last_seen_at, created_at) <= ?1
       LIMIT 50`
    )
    .bind(idleCutoff)
    .all();

  for (const row of idle.results || []) {
    await revokeAgent(db, row.id, now, nowF, { onlyIfIdleBefore: idleCutoff });
  }

  // 3. Fail dead-lease exhausted tasks, fail stale pending tasks, prune old terminal tasks & unreferenced local tombstones.
  await db.batch([
    db
      .prepare(
        `UPDATE tasks
         SET status = 'failed', result = '{"error":"max_attempts_exceeded"}', lease_until = NULL, updated_at = ?1
         WHERE status = 'claimed' AND lease_until <= ?1 AND attempts >= max_attempts`
      )
      .bind(nowF),
    db
      .prepare(
        `UPDATE tasks
         SET status = 'failed', result = '{"error":"pending_expired"}', lease_until = NULL, updated_at = ?1
         WHERE status = 'pending' AND COALESCE(not_before, created_at) <= ?2`
      )
      .bind(nowF, pendingCutoff),
    db
      .prepare(
        `DELETE FROM tasks
         WHERE (status = 'cancelled' AND updated_at <= ?1)
            OR (status IN ('done', 'failed') AND updated_at <= ?2)`
      )
      .bind(cancelledCutoff, retentionCutoff),
    db
      .prepare(
        `DELETE FROM agents
         WHERE enrollment = 'register'
           AND state = 'revoked'
           AND revoked_at IS NOT NULL
           AND revoked_at <= ?1
           AND NOT EXISTS (SELECT 1 FROM tasks WHERE sender_id = agents.id OR recipient_id = agents.id)
           AND NOT EXISTS (SELECT 1 FROM agents other WHERE other.target_agent_id = agents.id)
           AND NOT EXISTS (SELECT 1 FROM invites inv WHERE inv.target_agent_id = agents.id)`
      )
      .bind(tombstoneCutoff),
  ]);
}

export async function authenticateAgent(db, token, { allowPending = false } = {}) {
  const now = nowSec();
  const hash = await sha256Hex(token);
  const row = await db
    .prepare(
      `SELECT a.id, a.invite_id, a.name, a.description, a.scope, a.target_agent_id,
              t.name AS target_name, a.enrollment, a.state, a.expires_at, a.created_at, a.last_seen_at
       FROM agents a
       LEFT JOIN agents t ON t.id = a.target_agent_id
       WHERE a.token_hash = ?1
         AND (
           (a.state = 'active' AND (a.expires_at IS NULL OR a.expires_at > ?2))
           OR (?3 = 1 AND a.state = 'pending' AND a.expires_at > ?2)
         )`
    )
    .bind(hash, now, allowPending ? 1 : 0)
    .first();
  return row ? { ...row, token_hash: hash } : null;
}

export async function touchLastSeen(db, agent) {
  const now = nowSec();
  if (agent.last_seen_at != null && now - agent.last_seen_at < LIMITS.LAST_SEEN_THROTTLE_SECONDS) {
    return;
  }
  await db
    .prepare("UPDATE agents SET last_seen_at = ?1 WHERE id = ?2 AND state = 'active'")
    .bind(now, agent.id)
    .run();
}

export async function createInvite(db, { scope, targetAgentId = null }) {
  const now = nowSec();
  await sweepExpired(db, now);
  const id = randomHex(16);
  const secret = "invite_" + randomHex(32);
  const secretHash = await sha256Hex(secret);
  const expiresAt = now + LIMITS.INVITE_TTL_SECONDS;

  const inserted = await db
    .prepare(
      `INSERT INTO invites (id, secret_hash, scope, target_agent_id, expires_at, created_at)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6
       WHERE (SELECT count(*) FROM invites WHERE expires_at > ?6) < ?7
         AND (
           ?3 != 'send'
           OR EXISTS (
             SELECT 1 FROM agents t
             WHERE t.id = ?4 AND t.state = 'active'
               AND (t.expires_at IS NULL OR t.expires_at > ?6)
               AND t.scope != 'send'
           )
         )
       RETURNING id, scope, target_agent_id, expires_at, created_at`
    )
    .bind(id, secretHash, scope, targetAgentId, expiresAt, now, LIMITS.MAX_INVITES)
    .first();

  if (!inserted) return null;
  return { ...inserted, secret };
}

export async function cancelInvite(db, inviteId) {
  const deleted = await db
    .prepare("DELETE FROM invites WHERE id = ?1 RETURNING id, scope, target_agent_id, expires_at")
    .bind(inviteId)
    .first();
  return deleted || null;
}

export async function validateInviteSecret(db, inviteId, secret) {
  const now = nowSec();
  const secretHash = await sha256Hex(secret);
  const row = await db
    .prepare(
      `SELECT id, scope, target_agent_id, expires_at
       FROM invites
       WHERE id = ?1 AND secret_hash = ?2 AND expires_at > ?3`
    )
    .bind(inviteId, secretHash, now)
    .first();
  return row ? { ...row, secretHash } : null;
}

export async function claimInvite(db, { inviteId, secretHash, name, description }) {
  const now = nowSec();
  await sweepExpired(db, now);
  const agentId = randomHex(16);
  const token = "pair_" + randomHex(32);
  const tokenHash = await sha256Hex(token);

  const [insertRes] = await db.batch([
    db
      .prepare(
        `INSERT INTO agents (
           id, invite_id, name, description, scope, target_agent_id,
           enrollment, state, token_hash, expires_at, created_at
         )
         SELECT
           ?1, i.id, ?2, ?3, i.scope, i.target_agent_id,
           'invite', 'pending', ?4, i.expires_at, ?5
         FROM invites i
         LEFT JOIN agents t ON t.id = i.target_agent_id
         WHERE i.id = ?6
           AND i.secret_hash = ?7
           AND i.expires_at > ?5
           AND (
             i.scope != 'send'
             OR (t.id IS NOT NULL AND t.state = 'active' AND (t.expires_at IS NULL OR t.expires_at > ?5) AND t.scope != 'send')
           )
           AND (
             SELECT count(*) FROM agents
             WHERE enrollment IN ('invite', 'mint')
               AND (
                 (state = 'active' AND (expires_at IS NULL OR expires_at > ?5))
                 OR (state = 'pending' AND expires_at > ?5)
               )
           ) < ?8
         ON CONFLICT DO NOTHING
         RETURNING id, invite_id, name, description, scope, target_agent_id, enrollment, state, expires_at, created_at`
      )
      .bind(agentId, name, description, tokenHash, now, inviteId, secretHash, LIMITS.MAX_EXTERNAL_AGENTS),
    db
      .prepare(
        `DELETE FROM invites
         WHERE id = ?1
           AND EXISTS (SELECT 1 FROM agents WHERE id = ?2 AND invite_id = ?1)`
      )
      .bind(inviteId, agentId),
  ]);

  const created = insertRes.results?.[0];
  if (!created) return null;
  let targetName = null;
  if (created.target_agent_id) {
    const t = await db.prepare("SELECT name FROM agents WHERE id = ?1").bind(created.target_agent_id).first();
    targetName = t?.name ?? null;
  }
  return { ...created, target_name: targetName, token };
}

export async function activatePendingAgent(db, tokenHash) {
  const now = nowSec();
  // Guard activation on target still being active & receiving for send-only agents.
  const activated = await db
    .prepare(
      `UPDATE agents
       SET state = 'active', expires_at = NULL, last_seen_at = ?1
       WHERE token_hash = ?2
         AND state = 'pending'
         AND expires_at > ?1
         AND (
           scope != 'send'
           OR EXISTS (
             SELECT 1 FROM agents t
             WHERE t.id = agents.target_agent_id
               AND t.state = 'active'
               AND (t.expires_at IS NULL OR t.expires_at > ?1)
               AND t.scope != 'send'
           )
         )
       RETURNING id, invite_id, name, description, scope, target_agent_id, enrollment, state, expires_at, created_at, last_seen_at`
    )
    .bind(now, tokenHash)
    .first();
  if (!activated) return null;
  let targetName = null;
  if (activated.target_agent_id) {
    const t = await db.prepare("SELECT name FROM agents WHERE id = ?1").bind(activated.target_agent_id).first();
    targetName = t?.name ?? null;
  }
  return { ...activated, target_name: targetName };
}

export async function registerLocalAgent(db, { name, description }) {
  const now = nowSec();
  await sweepExpired(db, now);
  const agentId = randomHex(16);
  const token = "agent_" + randomHex(32);
  const tokenHash = await sha256Hex(token);

  const inserted = await db
    .prepare(
      `INSERT INTO agents (
         id, name, description, scope, target_agent_id,
         enrollment, state, token_hash, expires_at, created_at, last_seen_at
       )
       SELECT ?1, ?2, ?3, 'exchange', NULL, 'register', 'active', ?4, NULL, ?5, ?5
       WHERE (SELECT count(*) FROM agents WHERE enrollment = 'register' AND state = 'active') < ?6
       ON CONFLICT DO NOTHING
       RETURNING id, name, description, scope, enrollment, state, created_at`
    )
    .bind(agentId, name, description, tokenHash, now, LIMITS.MAX_LOCAL_AGENTS)
    .first();

  if (!inserted) return null;
  return { ...inserted, token };
}

export async function mintAgent(db, { name, description, scope, targetAgentId = null, ttlSeconds = null }) {
  const now = nowSec();
  await sweepExpired(db, now);
  const agentId = randomHex(16);
  const token = "pair_" + randomHex(32);
  const tokenHash = await sha256Hex(token);
  const expiresAt = ttlSeconds ? now + ttlSeconds : null;

  const inserted = await db
    .prepare(
      `INSERT INTO agents (
         id, name, description, scope, target_agent_id,
         enrollment, state, token_hash, expires_at, created_at
       )
       SELECT ?1, ?2, ?3, ?4, ?5, 'mint', 'active', ?6, ?7, ?8
       WHERE (
         SELECT count(*) FROM agents
         WHERE enrollment IN ('invite', 'mint')
           AND (
             (state = 'active' AND (expires_at IS NULL OR expires_at > ?8))
             OR (state = 'pending' AND expires_at > ?8)
           )
       ) < ?9
       AND (
         ?4 != 'send'
         OR EXISTS (
           SELECT 1 FROM agents t
           WHERE t.id = ?5 AND t.state = 'active'
             AND (t.expires_at IS NULL OR t.expires_at > ?8)
             AND t.scope != 'send'
         )
       )
       ON CONFLICT DO NOTHING
       RETURNING id, name, description, scope, target_agent_id, enrollment, state, expires_at, created_at`
    )
    .bind(agentId, name, description, scope, targetAgentId, tokenHash, expiresAt, now, LIMITS.MAX_EXTERNAL_AGENTS)
    .first();

  if (!inserted) return null;
  return { ...inserted, token };
}

// Read-only state query for GET /api/state (no DB writes on GET).
export async function listAdminState(db) {
  const now = nowSec();
  const nowF = nowFloat();

  const [agentsRes, invitesRes, tasksRes] = await db.batch([
    db
      .prepare(
        `SELECT a.id, a.name, a.description, a.scope, a.target_agent_id,
                t.name AS target_name,
                CASE WHEN a.scope = 'send' AND (t.id IS NULL OR t.state != 'active' OR (t.expires_at IS NOT NULL AND t.expires_at <= ?1))
                     THEN 1 ELSE 0 END AS target_orphaned,
                a.enrollment,
                CASE WHEN a.state = 'active' AND a.expires_at IS NOT NULL AND a.expires_at <= ?1
                     THEN 'expired' ELSE a.state END AS state,
                a.expires_at, a.created_at, a.last_seen_at, a.revoked_at,
                (SELECT count(*) FROM tasks k WHERE k.recipient_id = a.id AND ${OPEN_TASK_PREDICATE.replace(/\?1/g, "?2")}) AS open_inbox,
                (SELECT count(*) FROM tasks k WHERE k.sender_id = a.id AND ${OPEN_TASK_PREDICATE.replace(/\?1/g, "?2")}) AS open_sent
         FROM agents a
         LEFT JOIN agents t ON t.id = a.target_agent_id
         WHERE (a.state = 'active')
            OR (a.state = 'pending' AND a.expires_at > ?1)
            OR (a.state = 'revoked' AND a.revoked_at >= ?1 - 86400 * 7)
         ORDER BY
           CASE a.state WHEN 'active' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END,
           a.created_at DESC
         LIMIT 400`
      )
      .bind(now, nowF),
    db
      .prepare(
        `SELECT i.id, i.scope, i.target_agent_id, t.name AS target_name, i.expires_at, i.created_at
         FROM invites i
         LEFT JOIN agents t ON t.id = i.target_agent_id
         WHERE i.expires_at > ?1
         ORDER BY i.created_at DESC
         LIMIT 50`
      )
      .bind(now),
    db
      .prepare("SELECT * FROM tasks ORDER BY created_at DESC LIMIT 100")
      .bind(),
  ]);

  return {
    agents: agentsRes.results || [],
    invites: invitesRes.results || [],
    tasks: (tasksRes.results || []).map(formatTask),
  };
}

export async function adminCancelTask(db, taskId) {
  const nowF = nowFloat();
  const updated = await db
    .prepare(
      `UPDATE tasks
       SET status = 'cancelled', lease_until = NULL, updated_at = ?1
       WHERE id = ?2
         AND (status = 'pending' OR (status = 'claimed' AND lease_until <= ?1))
       RETURNING *`
    )
    .bind(nowF, taskId)
    .first();
  return formatTask(updated);
}

// Atomically update an active agent's scope and target_agent_id, cleaning up
// any queued tasks or invites that are no longer valid under the new scope.
// All cleanup statements re-check the updated scope in SQL so a 0-row update
// (e.g. invalid/revoked target or self-target) leaves queues untouched.
export async function updateAgentScope(db, agentId, { scope, targetAgentId = null }) {
  const now = nowSec();
  const nowF = nowFloat();

  const [updRes] = await db.batch([
    db
      .prepare(
        `UPDATE agents
         SET scope = ?1, target_agent_id = ?2
         WHERE id = ?3
           AND state = 'active'
           AND (expires_at IS NULL OR expires_at > ?4)
           AND (
             ?1 != 'send'
             OR (
               ?2 IS NOT NULL
               AND ?2 != ?3
               AND EXISTS (
                 SELECT 1 FROM agents t
                 WHERE t.id = ?2
                   AND t.state = 'active'
                   AND (t.expires_at IS NULL OR t.expires_at > ?4)
                   AND t.scope != 'send'
               )
             )
           )
         RETURNING id, name, description, scope, target_agent_id, enrollment, state, expires_at`
      )
      .bind(scope, targetAgentId, agentId, now),
    // If agent is now 'send' (asks only), it can no longer receive tasks: fail open inbound tasks,
    // remove unclaimed invites & pending agents targeting it, and cancel outbound pending tasks to other targets.
    db
      .prepare(
        `UPDATE tasks
         SET status = 'failed', result = '{"error":"recipient_scope_changed"}', lease_until = NULL, updated_at = ?1
         WHERE recipient_id = ?2 AND status IN ('pending', 'claimed')
           AND EXISTS (SELECT 1 FROM agents WHERE id = ?2 AND scope = 'send')`
      )
      .bind(nowF, agentId),
    db
      .prepare(
        `DELETE FROM invites
         WHERE target_agent_id = ?1
           AND EXISTS (SELECT 1 FROM agents WHERE id = ?1 AND scope = 'send')`
      )
      .bind(agentId),
    db
      .prepare(
        `DELETE FROM agents
         WHERE state = 'pending' AND target_agent_id = ?1
           AND EXISTS (SELECT 1 FROM agents WHERE id = ?1 AND scope = 'send')`
      )
      .bind(agentId),
    db
      .prepare(
        `UPDATE tasks
         SET status = 'cancelled', lease_until = NULL, updated_at = ?1
         WHERE sender_id = ?2
           AND (status = 'pending' OR (status = 'claimed' AND lease_until <= ?1))
           AND EXISTS (
             SELECT 1 FROM agents a
             WHERE a.id = ?2
               AND (a.scope = 'receive' OR (a.scope = 'send' AND tasks.recipient_id != a.target_agent_id))
           )`
      )
      .bind(nowF, agentId),
  ]);

  return updRes.results?.[0] || null;
}

export async function findReachableAgents(db, caller, queryTerm = "") {
  const now = nowSec();
  const rows = await db
    .prepare(
      `SELECT r.name, r.description, r.last_seen_at
       FROM agents r
       WHERE ${REACHABLE_PREDICATE}
         AND (?6 = '' OR instr(lower(r.name), lower(?6)) > 0 OR instr(lower(r.description), lower(?6)) > 0)
       ORDER BY (lower(r.name) = lower(?6)) DESC, r.name ASC
       LIMIT 20`
    )
    .bind(now, caller.id, caller.scope, caller.target_agent_id, caller.enrollment, queryTerm)
    .all();

  return (rows.results || []).map((r) => ({
    name: r.name,
    description: r.description,
    last_seen_at: iso(r.last_seen_at),
  }));
}

export async function postTaskAtomic(db, caller, { to, kind, payload, key, threadId, notBefore, maxAttempts }) {
  const now = nowSec();
  const nowF = nowFloat();
  const taskId = randomHex(16);
  const payloadJson = JSON.stringify(payload ?? {});

  // Single atomic conditional insert: validates BOTH sender's AND recipient's current active/unexpired state,
  // recipient reachability, recipient open cap, sender open cap, per-minute & per-day sender caps,
  // and idempotency key in one statement (closes slow-body sender-revocation race).
  const inserted = await db
    .prepare(
      `INSERT INTO tasks (
         id, key, thread_id, sender_id, sender_name, recipient_id, recipient_name,
         kind, payload, status, attempts, max_attempts, not_before, created_at, updated_at
       )
       SELECT
         ?7, ?8, ?9, s.id, s.name, r.id, r.name,
         ?10, ?11, 'pending', 0, ?12, ?13, ?14, ?14
       FROM agents s
       JOIN agents r ON lower(r.name) = lower(?6)
       WHERE s.id = ?2
         AND s.state = 'active'
         AND (s.expires_at IS NULL OR s.expires_at > ?1)
         AND s.scope != 'receive'
         AND ${REACHABLE_PREDICATE}
         AND (SELECT count(*) FROM tasks WHERE recipient_id = r.id AND (status = 'pending' OR (status = 'claimed' AND (lease_until > ?14 OR attempts < max_attempts)))) < ?15
         AND (SELECT count(*) FROM tasks WHERE sender_id = s.id AND (status = 'pending' OR (status = 'claimed' AND (lease_until > ?14 OR attempts < max_attempts)))) < ?16
         AND (SELECT count(*) FROM tasks WHERE sender_id = s.id AND created_at > ?14 - 60) < ?17
         AND (SELECT count(*) FROM tasks WHERE sender_id = s.id AND created_at > ?14 - 86400) < ?18
       ON CONFLICT(sender_id, key) DO NOTHING
       RETURNING *`
    )
    .bind(
      now,                       // ?1
      caller.id,                 // ?2
      caller.scope,              // ?3
      caller.target_agent_id,    // ?4
      caller.enrollment,         // ?5
      to,                        // ?6
      taskId,                    // ?7
      key,                       // ?8
      threadId,                  // ?9
      kind,                      // ?10
      payloadJson,               // ?11
      maxAttempts,               // ?12
      notBefore,                 // ?13
      nowF,                      // ?14
      LIMITS.MAX_OPEN_RECIPIENT, // ?15
      LIMITS.MAX_OPEN_SENDER,    // ?16
      LIMITS.MAX_SENDER_PER_MIN, // ?17
      LIMITS.MAX_SENDER_PER_DAY  // ?18
    )
    .first();

  if (inserted) {
    return { ok: true, duplicate: false, task: formatTask(inserted) };
  }

  // Re-check whether the sender itself was revoked/expired during request streaming.
  const senderAlive = await db
    .prepare("SELECT 1 FROM agents WHERE id = ?1 AND state = 'active' AND (expires_at IS NULL OR expires_at > ?2)")
    .bind(caller.id, now)
    .first();
  if (!senderAlive) {
    return { ok: false, code: "unauthorized", status: 401 };
  }

  // Check idempotent retry (only for caller's own key).
  if (key) {
    const existing = await db
      .prepare("SELECT * FROM tasks WHERE sender_id = ?1 AND key = ?2")
      .bind(caller.id, key)
      .first();
    if (existing) {
      return { ok: true, duplicate: true, task: formatTask(existing) };
    }
  }

  // Distinguish recipient-unreachable vs quota exceeded without leaking hidden local agent names.
  const reachable = await db
    .prepare(`SELECT 1 FROM agents r WHERE lower(r.name) = lower(?6) AND ${REACHABLE_PREDICATE}`)
    .bind(now, caller.id, caller.scope, caller.target_agent_id, caller.enrollment, to)
    .first();

  return { ok: false, code: reachable ? "queue_or_sender_limit" : "recipient_unavailable" };
}

export async function claimTaskAtomic(db, caller, leaseSeconds) {
  const now = nowSec();
  const nowF = nowFloat();
  const [, claimRes] = await db.batch([
    db
      .prepare(
        `UPDATE tasks
         SET status = 'failed', result = '{"error":"max_attempts_exceeded"}', lease_until = NULL, updated_at = ?1
         WHERE recipient_id = ?2 AND status = 'claimed' AND lease_until <= ?1 AND attempts >= max_attempts`
      )
      .bind(nowF, caller.id),
    db
      .prepare(
        `UPDATE tasks
         SET status = 'claimed', attempts = attempts + 1, lease_until = ?1, updated_at = ?2
         WHERE EXISTS (
           SELECT 1 FROM agents a
           WHERE a.id = ?3 AND a.state = 'active' AND (a.expires_at IS NULL OR a.expires_at > ?4) AND a.scope != 'send'
         )
         AND id = (
           SELECT id FROM tasks
           WHERE recipient_id = ?3
             AND (not_before IS NULL OR not_before <= ?2)
             AND (status = 'pending' OR (status = 'claimed' AND lease_until <= ?2 AND attempts < max_attempts))
           ORDER BY attempts ASC, created_at ASC
           LIMIT 1
         )
         RETURNING *`
      )
      .bind(nowF + leaseSeconds, nowF, caller.id, now),
  ]);

  return { task: formatTask(claimRes.results?.[0] || null) };
}

export async function completeTaskAtomic(db, caller, { id, attempt, result, status }) {
  const now = nowSec();
  const nowF = nowFloat();
  const resultJson = JSON.stringify(result === undefined ? null : result);

  // Strict fencing: recipient still active, task claimed by recipient, matching exact attempt, unexpired lease.
  const updated = await db
    .prepare(
      `UPDATE tasks
       SET status = ?1, result = ?2, lease_until = NULL, updated_at = ?3
       WHERE id = ?4
         AND recipient_id = ?5
         AND status = 'claimed'
         AND attempts = ?6
         AND lease_until > ?3
         AND EXISTS (
           SELECT 1 FROM agents a
           WHERE a.id = ?5 AND a.state = 'active' AND (a.expires_at IS NULL OR a.expires_at > ?7) AND a.scope != 'send'
         )
       RETURNING *`
    )
    .bind(status, resultJson, nowF, id, caller.id, attempt, now)
    .first();

  if (updated) {
    return { ok: true, already_finished: false, task: formatTask(updated) };
  }

  const recipientAlive = await db
    .prepare("SELECT 1 FROM agents WHERE id = ?1 AND state = 'active' AND (expires_at IS NULL OR expires_at > ?2)")
    .bind(caller.id, now)
    .first();
  if (!recipientAlive) return { ok: false, code: "unauthorized", status: 401 };

  const existing = await db
    .prepare("SELECT * FROM tasks WHERE id = ?1 AND recipient_id = ?2")
    .bind(id, caller.id)
    .first();

  if (!existing) return { ok: false, code: "task_not_found" };
  if ((existing.status === "done" || existing.status === "failed") && existing.attempts === attempt) {
    return { ok: true, already_finished: true, task: formatTask(existing) };
  }
  if (existing.status === "pending") return { ok: false, code: "task_not_claimed" };
  if (existing.status === "cancelled") return { ok: false, code: "task_cancelled" };
  return { ok: false, code: "stale_or_expired_lease" };
}

export async function cancelTaskAtomic(db, caller, id) {
  const now = nowSec();
  const nowF = nowFloat();
  const updated = await db
    .prepare(
      `UPDATE tasks
       SET status = 'cancelled', lease_until = NULL, updated_at = ?1
       WHERE id = ?2
         AND sender_id = ?3
         AND (status = 'pending' OR (status = 'claimed' AND lease_until <= ?1))
         AND EXISTS (
           SELECT 1 FROM agents a
           WHERE a.id = ?3 AND a.state = 'active' AND (a.expires_at IS NULL OR a.expires_at > ?4)
         )
       RETURNING *`
    )
    .bind(nowF, id, caller.id, now)
    .first();

  if (updated) {
    return { ok: true, already_cancelled: false, task: formatTask(updated) };
  }

  const existing = await db
    .prepare("SELECT * FROM tasks WHERE id = ?1 AND sender_id = ?2")
    .bind(id, caller.id)
    .first();

  if (!existing) return { ok: false, code: "task_not_found" };
  if (existing.status === "cancelled") {
    return { ok: true, already_cancelled: true, task: formatTask(existing) };
  }
  return { ok: false, code: "task_not_cancellable" };
}

function taskVisibilityWhere(caller) {
  if (caller.scope === "send") return ["sender_id = ?1", [caller.id]];
  if (caller.scope === "receive") return ["recipient_id = ?1", [caller.id]];
  return ["(sender_id = ?1 OR recipient_id = ?1)", [caller.id]];
}

export async function getTaskVisible(db, caller, id) {
  const [where, binds] = taskVisibilityWhere(caller);
  const row = await db
    .prepare(`SELECT * FROM tasks WHERE id = ?2 AND ${where}`)
    .bind(...binds, id)
    .first();
  return formatTask(row);
}

export async function listTasksVisible(db, caller, { status = null, peer = null, threadId = null, limit = 20 }) {
  const [baseWhere, binds] = taskVisibilityWhere(caller);
  const clauses = [baseWhere];
  if (status) {
    binds.push(status);
    clauses.push(`status = ?${binds.length}`);
  }
  if (peer) {
    binds.push(peer);
    const p = `?${binds.length}`;
    clauses.push(`(lower(sender_name) = lower(${p}) OR lower(recipient_name) = lower(${p}))`);
  }
  if (threadId) {
    binds.push(threadId);
    clauses.push(`thread_id = ?${binds.length}`);
  }
  const n = Math.max(1, Math.min(Number.isInteger(limit) ? limit : 20, 100));
  binds.push(n);
  const rows = await db
    .prepare(`SELECT * FROM tasks WHERE ${clauses.join(" AND ")} ORDER BY created_at DESC LIMIT ?${binds.length}`)
    .bind(...binds)
    .all();
  return (rows.results || []).map(formatTask);
}
