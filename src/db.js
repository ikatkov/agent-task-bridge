// Shared D1 data-access layer imported by both the API Worker and the Admin Worker.
// Every state transition uses conditional SQL or atomic db.batch() paired with an
// append-only audit_log entry. All internal joins, policies, and task links key strictly
// on immutable agent UUID (`id`), never on mutable `alias` or non-unique `name`.

import {
  LIMITS,
  isValidAlias,
  isValidUuid,
  newAgentId,
  randomHex,
  sha256Hex,
} from "./validation.js";

// Single reachability predicate shared identically by find_agents, recipient resolution, and post_task:
// - Recipient must be active, unexpired, and able to receive (scope != 'send').
// - Caller cannot target itself.
// - Receive-only callers match nothing.
// - Send-only callers match only their pinned target_agent_id (UUID).
// - Exchange callers can reach any active receiver.
export const REACHABLE_PREDICATE = `
  r.state = 'active'
  AND (r.expires_at IS NULL OR r.expires_at > ?1)
  AND r.scope != 'send'
  AND r.id != ?2
  AND (
    (?3 = 'send' AND r.id = ?4)
    OR ?3 = 'exchange'
  )
`;

const OPEN_TASK_PREDICATE = `(status = 'pending' OR (status = 'claimed' AND (lease_until > ?1 OR attempts < max_attempts)))`;
const AUDIT_RETENTION_SECONDS = 180 * 86400;
const AUDIT_MAX_ROWS = 50000;
const ADMIN_BODY_PREVIEW_CHARS = 8192;

export const nowSec = () => Math.floor(Date.now() / 1000);
export const nowFloat = () => Date.now() / 1000;
const iso = (t) => (t == null ? null : new Date(t * 1000).toISOString());

export const agentLabel = (a) => {
  if (!a) return "";
  if (a.alias) return a.alias;
  const id8 = typeof a.id === "string" && a.id.length >= 8 ? a.id.slice(0, 8) : "";
  return id8 ? `${a.name} (${id8})` : a.name || "";
};

const agentLabelSql = (p = "") =>
  `CASE WHEN ${p}alias IS NOT NULL THEN ${p}alias ELSE ${p}name || ' (' || substr(${p}id, 1, 8) || ')' END`;

function requireActor(actor) {
  if (!actor || typeof actor.type !== "string" || !["admin", "agent", "invite", "system"].includes(actor.type)) {
    throw new Error("audit actor is required");
  }
  return {
    type: actor.type,
    id: actor.id ?? null,
    label: actor.label ?? null,
    ip: actor.ip ?? null,
  };
}

// Structured off-database copy of audit events in Workers Logs (zero secrets, zero payloads).
function logAuditMirror(event, actor, subject, detail) {
  try {
    console.log(
      JSON.stringify({
        type: "audit",
        at: nowSec(),
        event,
        actor_type: actor.type,
        actor_id: actor.id,
        actor_label: actor.label,
        subject_type: subject?.type ?? null,
        subject_id: subject?.id ?? null,
        subject_label: subject?.label ?? null,
        detail: detail ?? null,
        ip: actor.ip ?? null,
      })
    );
  } catch {
    // Logging must never break a committed mutation.
  }
}

export async function recordAuditEvent(db, actor, event, subject = null, detail = null) {
  const a = requireActor(actor);
  const now = nowSec();
  let detailJson = null;
  if (detail !== null && detail !== undefined) {
    const raw = JSON.stringify(detail);
    detailJson = raw.length <= 1024 ? raw : JSON.stringify({ truncated: true });
  }
  await db
    .prepare(
      `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, subject_type, subject_id, subject_label, detail, ip)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`
    )
    .bind(
      now,
      a.type,
      a.id,
      a.label,
      event,
      subject?.type ?? null,
      subject?.id ?? null,
      subject?.label ?? null,
      detailJson,
      a.ip
    )
    .run();
  logAuditMirror(event, a, subject, detail);
}

export function formatTask(row, { includePayload = true, includeResult = true } = {}) {
  if (!row) return null;
  const out = {
    id: row.id,
    key: row.key,
    thread_id: row.thread_id,
    sender_id: row.sender_id,
    sender: row.sender_name,
    recipient_id: row.recipient_id,
    recipient: row.recipient_name,
    kind: row.kind,
    status: row.status,
    attempts: row.attempts,
    max_attempts: row.max_attempts,
    lease_until: iso(row.lease_until),
    not_before: iso(row.not_before),
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
    payload_bytes: typeof row.payload === "string" ? row.payload.length : 0,
    result_bytes: typeof row.result === "string" ? row.result.length : 0,
  };
  if (includePayload) {
    out.payload = JSON.parse(row.payload);
  }
  if (includeResult) {
    out.result = row.result == null ? null : JSON.parse(row.result);
  }
  return out;
}

export async function sweepExpired(db, now = nowSec(), actor = { type: "system", label: "sweep" }) {
  const a = requireActor(actor);
  const [invAud, pendAud] = await db.batch([
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, detail)
         SELECT ?1, ?2, ?3, ?4, 'sweep.invites_expired', json_object('count', count(*))
         FROM invites WHERE expires_at <= ?1
         HAVING count(*) > 0
         RETURNING id, detail`
      )
      .bind(now, a.type, a.id, a.label),
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, detail)
         SELECT ?1, ?2, ?3, ?4, 'sweep.pending_agents_expired', json_object('count', count(*))
         FROM agents WHERE state = 'pending' AND expires_at <= ?1
         HAVING count(*) > 0
         RETURNING id, detail`
      )
      .bind(now, a.type, a.id, a.label),
    db.prepare("DELETE FROM invites WHERE expires_at <= ?1").bind(now),
    db.prepare("DELETE FROM agents WHERE state = 'pending' AND expires_at <= ?1").bind(now),
  ]);

  if (invAud.results?.[0]) logAuditMirror("sweep.invites_expired", a, null, JSON.parse(invAud.results[0].detail));
  if (pendAud.results?.[0]) logAuditMirror("sweep.pending_agents_expired", a, null, JSON.parse(pendAud.results[0].detail));
}

// Guarded atomic revocation used by Admin UI, /unregister, and maintenance cron.
// Revoking an active agent frees its `alias` (via partial unique index `WHERE state != 'revoked'`)
// while preserving the row's immutable UUID tombstone for historical task/audit integrity.
export async function revokeAgent(db, agentId, actor, now = nowSec(), nowF = nowFloat(), options = {}) {
  const a = requireActor(actor);
  const { onlyIfExpired = false, eventName = null } = options;

  if (onlyIfExpired) {
    const ev = eventName || "agent.expired_revoked";
    const cond = "state = 'active' AND expires_at IS NOT NULL AND expires_at <= ?1";

    const [, updActive] = await db.batch([
      db
        .prepare(
          `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, subject_type, subject_id, subject_label, detail)
           SELECT ?1, ?3, ?4, ?5, ?6, 'agent', id, ${agentLabelSql()},
             json_object(
               'enrollment', enrollment,
               'alias', alias,
               'scope', scope,
               'tasks_failed', (SELECT count(*) FROM tasks WHERE recipient_id = agents.id AND status IN ('pending', 'claimed')),
               'tasks_cancelled', (SELECT count(*) FROM tasks WHERE sender_id = agents.id AND (status = 'pending' OR (status = 'claimed' AND lease_until <= ?7)))
             )
           FROM agents
           WHERE id = ?2 AND ${cond}`
        )
        .bind(now, agentId, a.type, a.id, a.label, ev, nowF),
      db
        .prepare(
          `UPDATE agents
           SET state = 'revoked', token_hash = NULL, notify_email = NULL, last_notified_at = NULL, revoked_at = ?1
           WHERE id = ?2 AND ${cond}
           RETURNING id, alias, name, 'revoked' AS outcome`
        )
        .bind(now, agentId),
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
    const res = updActive.results?.[0] || null;
    if (res) logAuditMirror(ev, a, { type: "agent", id: res.id, label: agentLabel(res) }, null);
    return res;
  }

  const activeEvent = eventName || (a.type === "agent" ? "agent.unregistered" : "agent.revoked");
  const [, , delPending, updActive] = await db.batch([
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, subject_type, subject_id, subject_label, detail)
         SELECT ?1, ?3, ?4, ?5, 'agent.pending_cancelled', 'agent', id, ${agentLabelSql()},
           json_object('enrollment', enrollment, 'alias', alias, 'scope', scope)
         FROM agents
         WHERE id = ?2 AND state = 'pending'`
      )
      .bind(now, agentId, a.type, a.id, a.label),
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, subject_type, subject_id, subject_label, detail)
         SELECT ?1, ?3, ?4, ?5, ?6, 'agent', id, ${agentLabelSql()},
           json_object(
             'enrollment', enrollment,
             'alias', alias,
             'scope', scope,
             'tasks_failed', (SELECT count(*) FROM tasks WHERE recipient_id = agents.id AND status IN ('pending', 'claimed')),
             'tasks_cancelled', (SELECT count(*) FROM tasks WHERE sender_id = agents.id AND (status = 'pending' OR (status = 'claimed' AND lease_until <= ?7)))
           )
         FROM agents
         WHERE id = ?2 AND state = 'active'`
      )
      .bind(now, agentId, a.type, a.id, a.label, activeEvent, nowF),
    db
      .prepare("DELETE FROM agents WHERE id = ?1 AND state = 'pending' RETURNING id, alias, name, 'cancelled' AS outcome")
      .bind(agentId),
    db
      .prepare(
        `UPDATE agents
         SET state = 'revoked', token_hash = NULL, notify_email = NULL, last_notified_at = NULL, revoked_at = ?1
         WHERE id = ?2 AND state = 'active'
         RETURNING id, alias, name, 'revoked' AS outcome`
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

  const res = delPending.results?.[0] || updActive.results?.[0] || null;
  if (res) {
    const ev = res.outcome === "cancelled" ? "agent.pending_cancelled" : activeEvent;
    logAuditMirror(ev, a, { type: "agent", id: res.id, label: agentLabel(res) }, null);
  }
  return res;
}

export async function revokeAllAgents(db, actor) {
  const a = requireActor(actor);
  const now = nowSec();
  const nowF = nowFloat();

  const [invAud] = await db.batch([
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, detail)
         SELECT ?1, ?2, ?3, ?4, 'invite.emergency_cancelled_all', json_object('count', count(*))
         FROM invites
         HAVING count(*) > 0
         RETURNING detail`
      )
      .bind(now, a.type, a.id, a.label),
    db.prepare("DELETE FROM invites").bind(),
  ]);
  const invitesCancelled = invAud.results?.[0] ? JSON.parse(invAud.results[0].detail).count : 0;

  const targets = await db
    .prepare("SELECT id FROM agents WHERE state IN ('active', 'pending')")
    .all();

  let revokedCount = 0;
  const revokedIds = [];
  for (const row of targets.results || []) {
    const res = await revokeAgent(db, row.id, a, now, nowF, { eventName: "agent.emergency_revoked" });
    if (res) {
      revokedCount++;
      revokedIds.push(row.id);
    }
  }

  return { revoked_agents: revokedCount, revoked_ids: revokedIds, cancelled_invites: invitesCancelled };
}

export async function runMaintenanceCron(db) {
  const sysActor = { type: "system", label: "cron" };
  const now = nowSec();
  const nowF = nowFloat();
  const pendingCutoff = nowF - LIMITS.PENDING_TASK_TTL_SECONDS;
  const cancelledCutoff = nowF - LIMITS.CANCELLED_TASK_RETENTION_SECONDS;
  const retentionCutoff = nowF - LIMITS.TERMINAL_TASK_RETENTION_SECONDS;
  const auditCutoff = now - AUDIT_RETENTION_SECONDS;

  await sweepExpired(db, now, sysActor);

  // 1. Revoke expired TTL agents (e.g. minted tokens past expires_at) and clean up their queues.
  const expiredActive = await db
    .prepare(
      `SELECT id FROM agents
       WHERE state = 'active' AND expires_at IS NOT NULL AND expires_at <= ?1
       LIMIT 50`
    )
    .bind(now)
    .all();

  const expiredIds = [];
  for (const row of expiredActive.results || []) {
    const res = await revokeAgent(db, row.id, sysActor, now, nowF, { onlyIfExpired: true });
    if (res) expiredIds.push(row.id);
  }

  // 2. Audit + fail dead-lease exhausted tasks, fail stale pending tasks, prune old terminal tasks & audit rows.
  await db.batch([
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_label, event, detail)
         SELECT ?1, 'system', 'cron', 'sweep.tasks',
           json_object(
             'dead_lease_failed', (SELECT count(*) FROM tasks WHERE status = 'claimed' AND lease_until <= ?2 AND attempts >= max_attempts),
             'pending_expired', (SELECT count(*) FROM tasks WHERE status = 'pending' AND COALESCE(not_before, created_at) <= ?3),
             'pruned', (SELECT count(*) FROM tasks WHERE (status = 'cancelled' AND updated_at <= ?4) OR (status IN ('done', 'failed') AND updated_at <= ?5))
           )
         WHERE EXISTS (SELECT 1 FROM tasks WHERE status = 'claimed' AND lease_until <= ?2 AND attempts >= max_attempts)
            OR EXISTS (SELECT 1 FROM tasks WHERE status = 'pending' AND COALESCE(not_before, created_at) <= ?3)
            OR EXISTS (SELECT 1 FROM tasks WHERE (status = 'cancelled' AND updated_at <= ?4) OR (status IN ('done', 'failed') AND updated_at <= ?5))`
      )
      .bind(now, nowF, pendingCutoff, cancelledCutoff, retentionCutoff),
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
        `INSERT INTO audit_log (at, actor_type, actor_label, event, detail)
         SELECT ?1, 'system', 'cron', 'audit.pruned', json_object('count', count(*))
         FROM audit_log
         WHERE at <= ?2
         HAVING count(*) > 0`
      )
      .bind(now, auditCutoff),
    db
      .prepare(
        `DELETE FROM audit_log
         WHERE at <= ?1
           AND id NOT IN (SELECT id FROM audit_log ORDER BY id DESC LIMIT ?2)`
      )
      .bind(auditCutoff, AUDIT_MAX_ROWS),
  ]);

  return { expired_ids: expiredIds };
}

export async function authenticateAgent(db, token, { allowPending = false } = {}) {
  const now = nowSec();
  const hash = await sha256Hex(token);
  const row = await db
    .prepare(
      `SELECT a.id, a.invite_id, a.alias, a.name, a.description, a.scope, a.target_agent_id,
              CASE WHEN t.id IS NULL THEN NULL ELSE ${agentLabelSql("t.")} END AS target_name,
              a.enrollment, a.state, a.cred_epoch, a.expires_at, a.created_at, a.last_seen_at,
              a.trust_level, a.trust_window_seconds, a.trust_revision, a.notify_email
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

export async function createInvite(
  db,
  { alias = null, scope, targetAgentId = null, trustLevel = "autonomous", trustWindowSeconds = 43200 },
  actor
) {
  const a = requireActor(actor);
  const now = nowSec();
  await sweepExpired(db, now);
  const id = randomHex(16);
  const secret = "invite_" + randomHex(32);
  const secretHash = await sha256Hex(secret);
  const expiresAt = now + LIMITS.INVITE_TTL_SECONDS;

  const [insertRes] = await db.batch([
    db
      .prepare(
        `INSERT INTO invites (
           id, secret_hash, alias, scope, target_agent_id, trust_level, trust_window_seconds, expires_at, created_at
         )
         SELECT ?1, ?2, ?10, ?3, ?4, ?8, ?9, ?5, ?6
         WHERE (SELECT count(*) FROM invites WHERE expires_at > ?6) < ?7
           AND (
             ?10 IS NULL
             OR NOT EXISTS (
               SELECT 1 FROM agents a2
               WHERE a2.alias = ?10 AND a2.state != 'revoked'
             )
           )
           AND (
             ?3 != 'send'
             OR EXISTS (
               SELECT 1 FROM agents t
               WHERE t.id = ?4 AND t.state = 'active'
                 AND (t.expires_at IS NULL OR t.expires_at > ?6)
                 AND t.scope != 'send'
             )
           )
         ON CONFLICT DO NOTHING
         RETURNING id, alias, scope, target_agent_id, trust_level, trust_window_seconds, expires_at, created_at`
      )
      .bind(id, secretHash, scope, targetAgentId, expiresAt, now, LIMITS.MAX_INVITES, trustLevel, trustWindowSeconds, alias),
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, subject_type, subject_id, detail)
         SELECT ?1, ?2, ?3, ?4, 'invite.created', 'invite', ?5,
           json_object('alias', ?10, 'scope', ?6, 'target_id', ?7, 'trust_level', ?8, 'trust_window_seconds', ?9)
         WHERE EXISTS (SELECT 1 FROM invites WHERE id = ?5)`
      )
      .bind(now, a.type, a.id, a.label, id, scope, targetAgentId, trustLevel, trustWindowSeconds, alias),
  ]);

  const inserted = insertRes.results?.[0];
  if (!inserted) return null;
  logAuditMirror("invite.created", a, { type: "invite", id }, {
    alias,
    scope,
    target_id: targetAgentId,
    trust_level: trustLevel,
    trust_window_seconds: trustWindowSeconds,
  });
  return { ...inserted, secret };
}

export async function cancelInvite(db, inviteId, actor) {
  const a = requireActor(actor);
  const now = nowSec();
  const [, delRes] = await db.batch([
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, subject_type, subject_id, detail)
         SELECT ?1, ?2, ?3, ?4, 'invite.cancelled', 'invite', id,
           json_object('alias', alias, 'scope', scope, 'target_id', target_agent_id)
         FROM invites
         WHERE id = ?5`
      )
      .bind(now, a.type, a.id, a.label, inviteId),
    db
      .prepare("DELETE FROM invites WHERE id = ?1 RETURNING id, alias, scope, target_agent_id, expires_at")
      .bind(inviteId),
  ]);
  const deleted = delRes.results?.[0] || null;
  if (deleted) logAuditMirror("invite.cancelled", a, { type: "invite", id: inviteId }, { scope: deleted.scope });
  return deleted;
}

export async function validateInviteSecret(db, inviteId, secret) {
  const now = nowSec();
  const secretHash = await sha256Hex(secret);
  const row = await db
    .prepare(
      `SELECT id, alias, scope, target_agent_id, expires_at
       FROM invites
       WHERE id = ?1 AND secret_hash = ?2 AND expires_at > ?3`
    )
    .bind(inviteId, secretHash, now)
    .first();
  return row ? { ...row, secretHash } : null;
}

export async function claimInvite(db, { inviteId, secretHash, name = null, description, notifyEmail = null }, actor) {
  const a = requireActor(actor);
  const now = nowSec();
  await sweepExpired(db, now);
  const agentId = newAgentId();
  const token = "pair_" + randomHex(32);
  const tokenHash = await sha256Hex(token);
  const cleanName = typeof name === "string" && name.trim() ? name.trim() : null;
  const candidateAutoAlias = cleanName && isValidAlias(cleanName.toLowerCase()) ? cleanName.toLowerCase() : null;

  const [insertRes] = await db.batch([
    db
      .prepare(
        `INSERT INTO agents (
           id, invite_id, alias, name, description, scope, target_agent_id,
           trust_level, trust_window_seconds, notify_email,
           enrollment, state, token_hash, expires_at, created_at
         )
         SELECT
           ?1,
           i.id,
           CASE
             WHEN i.alias IS NOT NULL THEN i.alias
             WHEN ?10 IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM agents a2 WHERE a2.alias = ?10 AND a2.state != 'revoked')
               AND NOT EXISTS (SELECT 1 FROM invites i2 WHERE i2.alias = ?10 AND i2.id != i.id AND i2.expires_at > ?5)
             THEN ?10
             ELSE NULL
           END,
           COALESCE(?2, i.alias),
           ?3,
           i.scope,
           i.target_agent_id,
           i.trust_level,
           i.trust_window_seconds,
           ?9,
           'invite',
           'pending',
           ?4,
           i.expires_at,
           ?5
         FROM invites i
         LEFT JOIN agents t ON t.id = i.target_agent_id
         WHERE i.id = ?6
           AND i.secret_hash = ?7
           AND i.expires_at > ?5
           AND COALESCE(?2, i.alias) IS NOT NULL
           AND (
             i.scope != 'send'
             OR (t.id IS NOT NULL AND t.state = 'active' AND (t.expires_at IS NULL OR t.expires_at > ?5) AND t.scope != 'send')
           )
           AND (
             SELECT count(*) FROM agents
             WHERE (state = 'active' AND (expires_at IS NULL OR expires_at > ?5))
                OR (state = 'pending' AND expires_at > ?5)
           ) < ?8
         ON CONFLICT DO NOTHING
         RETURNING id, invite_id, alias, name, description, scope, target_agent_id, trust_level, trust_window_seconds, notify_email, enrollment, state, expires_at, created_at`
      )
      .bind(
        agentId,
        cleanName,
        description,
        tokenHash,
        now,
        inviteId,
        secretHash,
        LIMITS.MAX_AGENTS,
        notifyEmail,
        candidateAutoAlias
      ),
    db
      .prepare(
        `DELETE FROM invites
         WHERE id = ?1
           AND EXISTS (SELECT 1 FROM agents WHERE id = ?2 AND invite_id = ?1)`
      )
      .bind(inviteId, agentId),
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, subject_type, subject_id, subject_label, detail, ip)
         SELECT ?1, ?2, ?3, ?4, 'invite.claimed', 'agent', id, ${agentLabelSql()},
           json_object('alias', alias, 'scope', scope, 'target_id', target_agent_id, 'invite_id', invite_id, 'has_email', CASE WHEN notify_email IS NOT NULL THEN 1 ELSE 0 END), ?5
         FROM agents
         WHERE id = ?6 AND invite_id = ?7`
      )
      .bind(now, a.type, a.id, a.label, a.ip, agentId, inviteId),
  ]);

  const created = insertRes.results?.[0];
  if (!created) return null;
  logAuditMirror(
    "invite.claimed",
    a,
    { type: "agent", id: created.id, label: agentLabel(created) },
    { alias: created.alias, scope: created.scope, target_id: created.target_agent_id }
  );
  let targetName = null;
  if (created.target_agent_id) {
    const t = await db
      .prepare(`SELECT ${agentLabelSql()} AS label FROM agents WHERE id = ?1`)
      .bind(created.target_agent_id)
      .first();
    targetName = t?.label ?? null;
  }
  return { ...created, target_name: targetName, token };
}

export async function activatePendingAgent(db, tokenHash, actor) {
  const a = requireActor(actor);
  const now = nowSec();
  const guard = `
    token_hash = ?2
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
  `;
  const [, updRes] = await db.batch([
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, subject_type, subject_id, subject_label, ip)
         SELECT ?1, ?3, id, ${agentLabelSql()}, 'agent.activated', 'agent', id, ${agentLabelSql()}, ?4
         FROM agents
         WHERE ${guard}`
      )
      .bind(now, tokenHash, a.type, a.ip),
    db
      .prepare(
        `UPDATE agents
         SET state = 'active', expires_at = NULL, last_seen_at = ?1
         WHERE ${guard}
         RETURNING id, invite_id, alias, name, description, scope, target_agent_id, notify_email, enrollment, state, cred_epoch, expires_at, created_at, last_seen_at`
      )
      .bind(now, tokenHash),
  ]);

  const activated = updRes.results?.[0];
  if (!activated) return null;
  const lbl = agentLabel(activated);
  logAuditMirror("agent.activated", { ...a, id: activated.id, label: lbl }, { type: "agent", id: activated.id, label: lbl }, null);
  let targetName = null;
  if (activated.target_agent_id) {
    const t = await db
      .prepare(`SELECT ${agentLabelSql()} AS label FROM agents WHERE id = ?1`)
      .bind(activated.target_agent_id)
      .first();
    targetName = t?.label ?? null;
  }
  return { ...activated, target_name: targetName };
}

export async function mintAgent(
  db,
  {
    alias = null,
    name,
    description,
    scope,
    targetAgentId = null,
    ttlSeconds = null,
    trustLevel = "autonomous",
    trustWindowSeconds = 43200,
    notifyEmail = null,
  },
  actor
) {
  const a = requireActor(actor);
  const now = nowSec();
  await sweepExpired(db, now);
  const agentId = newAgentId();
  const token = "pair_" + randomHex(32);
  const tokenHash = await sha256Hex(token);
  const expiresAt = ttlSeconds ? now + ttlSeconds : null;

  const [insertRes] = await db.batch([
    db
      .prepare(
        `INSERT INTO agents (
           id, alias, name, description, scope, target_agent_id,
           trust_level, trust_window_seconds, notify_email,
           enrollment, state, token_hash, expires_at, created_at
         )
         SELECT ?1, ?13, ?2, ?3, ?4, ?5, ?10, ?11, ?12, 'mint', 'active', ?6, ?7, ?8
         WHERE (
           SELECT count(*) FROM agents
           WHERE (state = 'active' AND (expires_at IS NULL OR expires_at > ?8))
              OR (state = 'pending' AND expires_at > ?8)
         ) < ?9
         AND (
           ?13 IS NULL
           OR NOT EXISTS (
             SELECT 1 FROM invites i WHERE i.alias = ?13 AND i.expires_at > ?8
           )
         )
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
         RETURNING id, alias, name, description, scope, target_agent_id, trust_level, trust_window_seconds, trust_revision, notify_email, enrollment, state, cred_epoch, expires_at, created_at`
      )
      .bind(
        agentId,
        name,
        description,
        scope,
        targetAgentId,
        tokenHash,
        expiresAt,
        now,
        LIMITS.MAX_AGENTS,
        trustLevel,
        trustWindowSeconds,
        notifyEmail,
        alias
      ),
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, subject_type, subject_id, subject_label, detail)
         SELECT ?1, ?2, ?3, ?4, 'agent.minted', 'agent', id, ${agentLabelSql()},
           json_object(
             'alias', alias,
             'scope', scope,
             'target_id', target_agent_id,
             'trust_level', trust_level,
             'trust_window_seconds', trust_window_seconds,
             'expires_at', expires_at
           )
         FROM agents
         WHERE id = ?5`
      )
      .bind(now, a.type, a.id, a.label, agentId),
  ]);

  const inserted = insertRes.results?.[0];
  if (!inserted) return null;
  logAuditMirror("agent.minted", a, { type: "agent", id: inserted.id, label: agentLabel(inserted) }, {
    alias,
    scope,
    target_id: targetAgentId,
    trust_level: trustLevel,
    trust_window_seconds: trustWindowSeconds,
    expires_at: expiresAt,
  });
  return { ...inserted, token };
}

// Reconnect (credential rotation on the same UUID principal): works for ALL active agents (invite or mint).
export async function rotateAgentToken(db, agentId, actor) {
  const a = requireActor(actor);
  const now = nowSec();
  const token = "pair_" + randomHex(32);
  const tokenHash = await sha256Hex(token);
  const guard = `
    id = ?2
    AND state = 'active'
    AND (expires_at IS NULL OR expires_at > ?1)
  `;

  const [, updRes] = await db.batch([
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, subject_type, subject_id, subject_label, detail)
         SELECT ?1, ?3, ?4, ?5, 'agent.token_rotated', 'agent', id, ${agentLabelSql()},
           json_object('scope', scope, 'cred_epoch', cred_epoch + 1, 'expires_at', expires_at)
         FROM agents
         WHERE ${guard}`
      )
      .bind(now, agentId, a.type, a.id, a.label),
    db
      .prepare(
        `UPDATE agents
         SET token_hash = ?3, cred_epoch = cred_epoch + 1
         WHERE ${guard}
         RETURNING id, alias, name, scope, cred_epoch, expires_at`
      )
      .bind(now, agentId, tokenHash),
  ]);

  const rotated = updRes.results?.[0];
  if (!rotated) return null;
  logAuditMirror("agent.token_rotated", a, { type: "agent", id: rotated.id, label: agentLabel(rotated) }, { cred_epoch: rotated.cred_epoch });
  return { ...rotated, token };
}

export async function listAdminState(db) {
  const now = nowSec();
  const nowF = nowFloat();

  const [agentsRes, invitesRes, countsRes] = await db.batch([
    db
      .prepare(
        `SELECT a.id, a.alias, a.name, a.description, a.scope, a.target_agent_id,
                a.trust_level, a.trust_window_seconds, a.trust_revision,
                a.cred_epoch, a.notify_email, a.last_notified_at,
                CASE WHEN t.id IS NULL THEN NULL ELSE ${agentLabelSql("t.")} END AS target_name,
                CASE WHEN a.scope = 'send' AND (
                       t.id IS NULL OR t.state != 'active' OR t.scope = 'send'
                       OR (t.expires_at IS NOT NULL AND t.expires_at <= ?1)
                     )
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
           (a.alias IS NOT NULL) DESC,
           a.created_at DESC
         LIMIT 400`
      )
      .bind(now, nowF),
    db
      .prepare(
        `SELECT i.id, i.alias, i.scope, i.target_agent_id,
                CASE WHEN t.id IS NULL THEN NULL ELSE ${agentLabelSql("t.")} END AS target_name,
                i.trust_level, i.trust_window_seconds,
                i.expires_at, i.created_at
         FROM invites i
         LEFT JOIN agents t ON t.id = i.target_agent_id
         WHERE i.expires_at > ?1
         ORDER BY i.created_at DESC
         LIMIT 50`
      )
      .bind(now),
    db
      .prepare(
        `SELECT
           (SELECT count(*) FROM tasks) AS total_tasks,
           (SELECT count(*) FROM tasks WHERE status IN ('pending', 'claimed')) AS open_tasks`
      )
      .bind(),
  ]);

  const counts = countsRes.results?.[0] || { total_tasks: 0, open_tasks: 0 };
  return {
    agents: agentsRes.results || [],
    invites: invitesRes.results || [],
    task_counts: counts,
  };
}

export async function listAdminMessages(db, { limit = 80 } = {}) {
  const n = Math.max(1, Math.min(Number.isInteger(limit) ? limit : 80, 100));
  const rows = await db
    .prepare(
      `SELECT k.id, k.key, k.thread_id, k.sender_id, k.sender_name, k.recipient_id, k.recipient_name,
              s.state AS sender_state, r.state AS recipient_state,
              k.kind, k.status, k.attempts, k.max_attempts,
              k.lease_until, k.not_before, k.created_at, k.updated_at,
              k.trust_action_id, k.trust_approved_by,
              k.nudge_status, k.nudge_at, k.nudge_email_id,
              k.reply_nudge_status, k.reply_nudge_at, k.reply_nudge_email_id,
              length(k.payload) AS payload_bytes,
              length(k.result) AS result_bytes,
              substr(k.payload, 1, ?1) AS payload_preview,
              substr(k.result, 1, ?1) AS result_preview
       FROM tasks k
       LEFT JOIN agents s ON s.id = k.sender_id
       LEFT JOIN agents r ON r.id = k.recipient_id
       ORDER BY k.created_at DESC
       LIMIT ?2`
    )
    .bind(ADMIN_BODY_PREVIEW_CHARS, n)
    .all();

  return (rows.results || []).map((r) => {
    const payloadTruncated = (r.payload_bytes || 0) > ADMIN_BODY_PREVIEW_CHARS;
    const resultTruncated = (r.result_bytes || 0) > ADMIN_BODY_PREVIEW_CHARS;
    let payload = null;
    let result = null;
    if (!payloadTruncated && r.payload_preview != null) {
      try { payload = JSON.parse(r.payload_preview); } catch { payload = r.payload_preview; }
    } else if (r.payload_preview != null) {
      payload = r.payload_preview;
    }
    if (!resultTruncated && r.result_preview != null) {
      try { result = JSON.parse(r.result_preview); } catch { result = r.result_preview; }
    } else if (r.result_preview != null) {
      result = r.result_preview;
    }
    return {
      id: r.id,
      key: r.key,
      thread_id: r.thread_id,
      sender_id: r.sender_id,
      sender: r.sender_name,
      sender_retired: r.sender_state === "revoked",
      recipient_id: r.recipient_id,
      recipient: r.recipient_name,
      recipient_retired: r.recipient_state === "revoked",
      kind: r.kind,
      status: r.status,
      attempts: r.attempts,
      max_attempts: r.max_attempts,
      lease_until: iso(r.lease_until),
      not_before: iso(r.not_before),
      created_at: iso(r.created_at),
      updated_at: iso(r.updated_at),
      trust_action_id: r.trust_action_id ?? null,
      trust_approved_by: r.trust_approved_by ?? null,
      nudge_status: r.nudge_status ?? null,
      nudge_at: r.nudge_at ?? null,
      nudge_email_id: r.nudge_email_id ?? null,
      reply_nudge_status: r.reply_nudge_status ?? null,
      reply_nudge_at: r.reply_nudge_at ?? null,
      reply_nudge_email_id: r.reply_nudge_email_id ?? null,
      payload_bytes: r.payload_bytes || 0,
      result_bytes: r.result_bytes || 0,
      payload_truncated: payloadTruncated,
      result_truncated: resultTruncated,
      payload,
      result,
    };
  });
}

export async function getAdminTask(db, taskId) {
  const row = await db.prepare("SELECT * FROM tasks WHERE id = ?1").bind(taskId).first();
  if (!row) return null;
  return {
    ...formatTask(row),
    trust_action_id: row.trust_action_id ?? null,
    trust_approved_by: row.trust_approved_by ?? null,
    nudge_status: row.nudge_status ?? null,
    nudge_at: row.nudge_at ?? null,
    nudge_email_id: row.nudge_email_id ?? null,
    reply_nudge_status: row.reply_nudge_status ?? null,
    reply_nudge_at: row.reply_nudge_at ?? null,
    reply_nudge_email_id: row.reply_nudge_email_id ?? null,
  };
}

export async function listAuditLog(db, { beforeId = null, limit = 100 } = {}) {
  const n = Math.max(1, Math.min(Number.isInteger(limit) ? limit : 100, 200));
  const stmt =
    beforeId !== null
      ? db.prepare("SELECT * FROM audit_log WHERE id < ?1 ORDER BY id DESC LIMIT ?2").bind(beforeId, n)
      : db.prepare("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?1").bind(n);
  const rows = await stmt.all();
  return (rows.results || []).map((r) => ({
    id: r.id,
    at: r.at,
    actor_type: r.actor_type,
    actor_id: r.actor_id,
    actor_label: r.actor_label,
    event: r.event,
    subject_type: r.subject_type,
    subject_id: r.subject_id,
    subject_label: r.subject_label,
    detail: r.detail ? JSON.parse(r.detail) : null,
    ip: r.ip,
  }));
}

export async function adminCancelTask(db, taskId, actor) {
  const a = requireActor(actor);
  const now = nowSec();
  const nowF = nowFloat();
  const guard = `id = ?2 AND (status = 'pending' OR (status = 'claimed' AND lease_until <= ?1))`;
  const [, updRes] = await db.batch([
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, subject_type, subject_id, detail)
         SELECT ?3, ?4, ?5, ?6, 'task.cancelled', 'task', id,
           json_object('sender', sender_name, 'recipient', recipient_name, 'kind', kind, 'prior_status', status)
         FROM tasks
         WHERE ${guard}`
      )
      .bind(nowF, taskId, now, a.type, a.id, a.label),
    db
      .prepare(
        `UPDATE tasks
         SET status = 'cancelled', lease_until = NULL, updated_at = ?1
         WHERE ${guard}
         RETURNING *`
      )
      .bind(nowF, taskId),
  ]);
  const cancelled = formatTask(updRes.results?.[0] || null, { includePayload: false, includeResult: false });
  if (cancelled) logAuditMirror("task.cancelled", a, { type: "task", id: cancelled.id }, { sender: cancelled.sender, recipient: cancelled.recipient });
  return cancelled;
}

export async function updateAgentScope(
  db,
  agentId,
  {
    scope,
    targetAgentId = null,
    trustLevel = null,
    trustWindowSeconds = null,
    alias = undefined,
    notifyEmail = undefined,
  },
  actor
) {
  const a = requireActor(actor);
  const now = nowSec();
  const nowF = nowFloat();
  const updateEmail = notifyEmail !== undefined ? 1 : 0;
  const emailVal = notifyEmail === undefined ? null : notifyEmail;
  const updateAlias = alias !== undefined ? 1 : 0;
  const aliasVal = alias === undefined ? null : alias;

  const guard = `
    id = ?3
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
    AND (
      ?13 = 0
      OR ?14 IS NULL
      OR (
        NOT EXISTS (SELECT 1 FROM agents a2 WHERE a2.alias = ?14 AND a2.id != ?3 AND a2.state != 'revoked')
        AND NOT EXISTS (SELECT 1 FROM invites i2 WHERE i2.alias = ?14 AND i2.expires_at > ?4)
      )
    )
  `;

  const [, updRes] = await db.batch([
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, subject_type, subject_id, subject_label, detail)
         SELECT ?4, ?5, ?6, ?7, 'agent.scope_changed', 'agent', id,
           CASE WHEN (CASE WHEN ?13 = 1 THEN ?14 ELSE alias END) IS NOT NULL
                THEN (CASE WHEN ?13 = 1 THEN ?14 ELSE alias END)
                ELSE name || ' (' || substr(id, 1, 8) || ')' END,
           json_object(
             'from_scope', scope,
             'to_scope', ?1,
             'from_target', target_agent_id,
             'to_target', ?2,
             'from_alias', alias,
             'to_alias', CASE WHEN ?13 = 1 THEN ?14 ELSE alias END,
             'to_trust_level', COALESCE(?9, trust_level),
             'to_trust_window_seconds', COALESCE(?10, trust_window_seconds),
             'has_email', CASE WHEN ?11 = 1 THEN (CASE WHEN ?12 IS NOT NULL THEN 1 ELSE 0 END) ELSE (CASE WHEN notify_email IS NOT NULL THEN 1 ELSE 0 END) END,
             'tasks_failed', CASE WHEN ?1 = 'send' THEN (SELECT count(*) FROM tasks WHERE recipient_id = agents.id AND status IN ('pending', 'claimed')) ELSE 0 END,
             'tasks_cancelled', CASE WHEN ?1 = 'receive' THEN (SELECT count(*) FROM tasks WHERE sender_id = agents.id AND (status = 'pending' OR (status = 'claimed' AND lease_until <= ?8)))
                                     WHEN ?1 = 'send' THEN (SELECT count(*) FROM tasks WHERE sender_id = agents.id AND recipient_id != ?2 AND (status = 'pending' OR (status = 'claimed' AND lease_until <= ?8)))
                                     ELSE 0 END
           )
         FROM agents
         WHERE ${guard}`
      )
      .bind(
        scope,
        targetAgentId,
        agentId,
        now,
        a.type,
        a.id,
        a.label,
        nowF,
        trustLevel,
        trustWindowSeconds,
        updateEmail,
        emailVal,
        updateAlias,
        aliasVal
      ),
    db
      .prepare(
        `UPDATE agents
         SET scope = ?1,
             target_agent_id = ?2,
             trust_level = COALESCE(?5, trust_level),
             trust_window_seconds = COALESCE(?6, trust_window_seconds),
             notify_email = CASE WHEN ?7 = 1 THEN ?8 ELSE notify_email END,
             last_notified_at = CASE WHEN ?7 = 1 AND COALESCE(notify_email, '') != COALESCE(?8, '') THEN NULL ELSE last_notified_at END,
             alias = CASE WHEN ?13 = 1 THEN ?14 ELSE alias END
         WHERE ${guard}
         RETURNING id, alias, name, description, scope, target_agent_id, trust_level, trust_window_seconds, trust_revision, notify_email, enrollment, state, expires_at`
      )
      .bind(
        scope,
        targetAgentId,
        agentId,
        now,
        trustLevel,
        trustWindowSeconds,
        updateEmail,
        emailVal,
        null,
        null,
        null,
        null,
        updateAlias,
        aliasVal
      ),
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

  const updated = updRes.results?.[0] || null;
  if (updated) {
    logAuditMirror("agent.scope_changed", a, { type: "agent", id: updated.id, label: agentLabel(updated) }, { to_scope: scope, to_target: targetAgentId, to_alias: updated.alias });
  }
  return updated;
}

export async function updateAgentNotifyEmail(db, agentId, notifyEmail, actor) {
  const a = requireActor(actor);
  const now = nowSec();
  const guard = `id = ?1 AND state = 'active' AND (expires_at IS NULL OR expires_at > ?2)`;
  const [, updRes] = await db.batch([
    db
      .prepare(
        `INSERT INTO audit_log (at, actor_type, actor_id, actor_label, event, subject_type, subject_id, subject_label, detail, ip)
         SELECT ?2, ?3, ?4, ?5, 'agent.email_updated', 'agent', id, ${agentLabelSql()},
           json_object('has_email', CASE WHEN ?6 IS NOT NULL THEN 1 ELSE 0 END), ?7
         FROM agents
         WHERE ${guard}`
      )
      .bind(agentId, now, a.type, a.id, a.label, notifyEmail, a.ip),
    db
      .prepare(
        `UPDATE agents
         SET notify_email = ?3,
             last_notified_at = NULL
         WHERE ${guard}
         RETURNING id, alias, name, notify_email`
      )
      .bind(agentId, now, notifyEmail),
  ]);
  const updated = updRes.results?.[0] || null;
  if (updated) {
    logAuditMirror("agent.email_updated", a, { type: "agent", id: updated.id, label: agentLabel(updated) }, { has_email: Boolean(notifyEmail) });
  }
  return updated;
}

export async function syncAgentTrustInDb(db, agentId, { trustLevel, trustWindowSeconds = null, trustRevision = null }) {
  await db
    .prepare(
      `UPDATE agents
       SET trust_level = ?1,
           trust_window_seconds = COALESCE(?2, trust_window_seconds),
           trust_revision = COALESCE(?3, trust_revision)
       WHERE id = ?4 AND state != 'revoked'`
    )
    .bind(trustLevel, trustWindowSeconds, trustRevision, agentId)
    .run();
}

// Single canonical recipient lookup: matches ONLY exact UUID (`id`) OR active operator-verified `alias`.
// NEVER resolves untrusted self-reported `name` for routing.
export async function resolveRecipientByRef(db, ref) {
  const clean = typeof ref === "string" ? ref.trim().toLowerCase() : "";
  if (!clean) return null;
  if (isValidUuid(clean)) {
    return (
      (await db
        .prepare(
          `SELECT id, alias, name, scope, target_agent_id, enrollment, state, expires_at,
                  trust_level, trust_window_seconds, trust_revision
           FROM agents WHERE id = ?1`
        )
        .bind(clean)
        .first()) ?? null
    );
  }
  return (
    (await db
      .prepare(
        `SELECT id, alias, name, scope, target_agent_id, enrollment, state, expires_at,
                trust_level, trust_window_seconds, trust_revision
         FROM agents WHERE alias = ?1 AND state != 'revoked'`
      )
      .bind(clean)
      .first()) ?? null
  );
}

export async function findReachableAgents(db, caller, queryTerm = "") {
  const now = nowSec();
  const rows = await db
    .prepare(
      `SELECT r.id, r.alias, r.name, r.description, r.last_seen_at
       FROM agents r
       WHERE ${REACHABLE_PREDICATE}
         AND (
           ?5 = ''
           OR lower(COALESCE(r.alias, '')) = lower(?5)
           OR instr(lower(COALESCE(r.alias, '')), lower(?5)) > 0
           OR instr(lower(r.name), lower(?5)) > 0
           OR instr(lower(r.description), lower(?5)) > 0
           OR lower(r.id) = lower(?5)
         )
       ORDER BY
         (lower(COALESCE(r.alias, '')) = lower(?5)) DESC,
         (r.alias IS NOT NULL) DESC,
         COALESCE(r.alias, r.name) ASC
       LIMIT 20`
    )
    .bind(now, caller.id, caller.scope, caller.target_agent_id, queryTerm)
    .all();

  return (rows.results || []).map((r) => ({
    id: r.id,
    alias: r.alias ?? null,
    name: r.name,
    description: r.description,
    last_seen_at: iso(r.last_seen_at),
  }));
}

// Enqueue strictly by immutable recipient UUID (`toId`) — never resolves alias/name at write time.
export async function postTaskAtomic(
  db,
  caller,
  {
    toId,
    kind,
    payload,
    key,
    threadId,
    notBefore,
    maxAttempts,
    trustActionId = null,
    trustApprovedBy = null,
    includeBodies = false,
  }
) {
  const now = nowSec();
  const nowF = nowFloat();
  const taskId = randomHex(16);
  const payloadJson = JSON.stringify(payload ?? {});

  const inserted = await db
    .prepare(
      `INSERT INTO tasks (
         id, key, thread_id, sender_id, sender_name, recipient_id, recipient_name,
         kind, payload, status, attempts, max_attempts, not_before, created_at, updated_at,
         trust_action_id, trust_approved_by
       )
       SELECT
         ?6, ?7, ?8,
         s.id,
         CASE WHEN s.alias IS NOT NULL THEN s.alias ELSE s.name || ' (' || substr(s.id, 1, 8) || ')' END,
         r.id,
         CASE WHEN r.alias IS NOT NULL THEN r.alias ELSE r.name || ' (' || substr(r.id, 1, 8) || ')' END,
         ?9, ?10, 'pending', 0, ?11, ?12, ?13, ?13, ?18, ?19
       FROM agents s
       JOIN agents r ON r.id = ?5
       WHERE s.id = ?2
         AND s.state = 'active'
         AND (s.expires_at IS NULL OR s.expires_at > ?1)
         AND s.scope != 'receive'
         AND ${REACHABLE_PREDICATE}
         AND (SELECT count(*) FROM tasks WHERE recipient_id = r.id AND (status = 'pending' OR (status = 'claimed' AND (lease_until > ?13 OR attempts < max_attempts)))) < ?14
         AND (SELECT count(*) FROM tasks WHERE sender_id = s.id AND (status = 'pending' OR (status = 'claimed' AND (lease_until > ?13 OR attempts < max_attempts)))) < ?15
         AND (SELECT count(*) FROM tasks WHERE sender_id = s.id AND created_at > ?13 - 60) < ?16
         AND (SELECT count(*) FROM tasks WHERE sender_id = s.id AND created_at > ?13 - 86400) < ?17
       ON CONFLICT DO NOTHING
       RETURNING *`
    )
    .bind(
      now,
      caller.id,
      caller.scope,
      caller.target_agent_id,
      toId,
      taskId,
      key,
      threadId,
      kind,
      payloadJson,
      maxAttempts,
      notBefore,
      nowF,
      LIMITS.MAX_OPEN_RECIPIENT,
      LIMITS.MAX_OPEN_SENDER,
      LIMITS.MAX_SENDER_PER_MIN,
      LIMITS.MAX_SENDER_PER_DAY,
      trustActionId,
      trustApprovedBy
    )
    .first();

  if (inserted) {
    return {
      ok: true,
      duplicate: false,
      task: formatTask(inserted, { includePayload: includeBodies, includeResult: includeBodies }),
    };
  }

  const senderAlive = await db
    .prepare("SELECT 1 FROM agents WHERE id = ?1 AND state = 'active' AND (expires_at IS NULL OR expires_at > ?2)")
    .bind(caller.id, now)
    .first();
  if (!senderAlive) {
    return { ok: false, code: "unauthorized", status: 401 };
  }

  if (trustActionId) {
    const existingByAction = await db
      .prepare("SELECT * FROM tasks WHERE trust_action_id = ?1")
      .bind(trustActionId)
      .first();
    if (existingByAction) {
      return {
        ok: true,
        duplicate: true,
        task: formatTask(existingByAction, { includePayload: includeBodies, includeResult: includeBodies }),
      };
    }
  }

  if (key) {
    const existing = await db
      .prepare("SELECT * FROM tasks WHERE sender_id = ?1 AND key = ?2")
      .bind(caller.id, key)
      .first();
    if (existing) {
      return {
        ok: true,
        duplicate: true,
        task: formatTask(existing, { includePayload: includeBodies, includeResult: includeBodies }),
      };
    }
  }

  const reachable = await db
    .prepare(`SELECT 1 FROM agents r WHERE r.id = ?5 AND ${REACHABLE_PREDICATE}`)
    .bind(now, caller.id, caller.scope, caller.target_agent_id, toId)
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

  const claimed = claimRes.results?.[0] || null;
  if (!claimed) {
    // Inbox drained — re-arm email wakeup so the next incoming task nudges immediately.
    await db
      .prepare("UPDATE agents SET last_notified_at = NULL WHERE id = ?1 AND last_notified_at IS NOT NULL")
      .bind(caller.id)
      .run();
  }
  return { task: formatTask(claimed) };
}

export async function completeTaskAtomic(db, caller, { id, attempt, result, status, includeBodies = false }) {
  const now = nowSec();
  const nowF = nowFloat();
  const resultJson = JSON.stringify(result === undefined ? null : result);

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
    return {
      ok: true,
      already_finished: false,
      trust_action_id: updated.trust_action_id ?? null,
      task: formatTask(updated, { includePayload: includeBodies, includeResult: includeBodies }),
    };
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
    return {
      ok: true,
      already_finished: true,
      task: formatTask(existing, { includePayload: includeBodies, includeResult: includeBodies }),
    };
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
    return { ok: true, already_cancelled: false, task: formatTask(updated, { includePayload: false, includeResult: false }) };
  }

  const existing = await db
    .prepare("SELECT * FROM tasks WHERE id = ?1 AND sender_id = ?2")
    .bind(id, caller.id)
    .first();

  if (!existing) return { ok: false, code: "task_not_found" };
  if (existing.status === "cancelled") {
    return { ok: true, already_cancelled: true, task: formatTask(existing, { includePayload: false, includeResult: false }) };
  }
  return { ok: false, code: "task_not_cancellable" };
}

function taskVisibilityWhere(caller) {
  if (caller.scope === "send") return ["sender_id = ?1", [caller.id]];
  if (caller.scope === "receive") return ["recipient_id = ?1", [caller.id]];
  return ["(sender_id = ?1 OR recipient_id = ?1)", [caller.id]];
}

export async function getTaskVisible(db, caller, id, { includePayload = true, includeResult = true } = {}) {
  const [where, binds] = taskVisibilityWhere(caller);
  const row = await db
    .prepare(`SELECT * FROM tasks WHERE id = ?2 AND ${where}`)
    .bind(...binds, id)
    .first();
  return formatTask(row, { includePayload, includeResult });
}

export async function listTasksVisible(
  db,
  caller,
  { status = null, peer = null, threadId = null, limit = 20, includeBodies = false }
) {
  const [baseWhere, binds] = taskVisibilityWhere(caller);
  const clauses = [baseWhere];
  if (status) {
    binds.push(status);
    clauses.push(`status = ?${binds.length}`);
  }
  if (peer) {
    binds.push(peer);
    const p = `?${binds.length}`;
    clauses.push(
      `(sender_id = ${p} OR recipient_id = ${p} OR lower(sender_name) = lower(${p}) OR lower(recipient_name) = lower(${p}))`
    );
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
  return (rows.results || []).map((r) => formatTask(r, { includePayload: includeBodies, includeResult: includeBodies }));
}
