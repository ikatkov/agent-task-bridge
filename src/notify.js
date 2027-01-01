// Shallow, zero-payload email wakeup nudges via Cloudflare Email Service.
// Never includes task payloads, results, or user-authored descriptions so
// email nudges cannot become a data-exfiltration or phishing vector.

import { LIMITS } from "./validation.js";
import { recordAuditEvent } from "./db.js";

const nowSec = () => Math.floor(Date.now() / 1000);

function escapeHtml(text) {
  return String(text || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function setTaskNudgeStatus(db, taskId, status, at = null) {
  if (!taskId || !db) return;
  try {
    await db
      .prepare("UPDATE tasks SET nudge_status = ?1, nudge_at = ?2 WHERE id = ?3")
      .bind(status, at, taskId)
      .run();
  } catch {
    // Non-fatal; task is already enqueued.
  }
}

/**
 * Best-effort wakeup email when a task becomes immediately deliverable to
 * a recipient with `notify_email` on file.
 *
 * - Coalesces bursts via an atomic per-recipient D1 cooldown (`last_notified_at`).
 * - `claimTaskAtomic` clears `last_notified_at` when an inbox drains, so the
 *   next task after a quiet period wakes the agent immediately.
 * - Records `tasks.nudge_status` / `tasks.nudge_at` so operators can inspect
 *   delivery status directly in the Messages view, and logs send/fail outcomes
 *   to `audit_log` (zero PII, zero payloads).
 * - Never throws.
 */
export async function maybeSendTaskNudge(
  env,
  db,
  { taskId = null, recipientId, senderName, kind, notBefore = null, force = false }
) {
  const now = nowSec();
  if (!env?.EMAIL || !env?.NOTIFY_FROM) {
    await setTaskNudgeStatus(db, taskId, "unconfigured", now);
    return { ok: false, status: "unconfigured", at: now };
  }

  if (!force && typeof notBefore === "number" && notBefore > now + 30) {
    // Future-scheduled task — do not wake the recipient prematurely.
    await setTaskNudgeStatus(db, taskId, "scheduled", now);
    return { ok: false, status: "scheduled", at: now };
  }

  let row = null;
  try {
    row = await db
      .prepare(
        `UPDATE agents
         SET last_notified_at = ?1
         WHERE id = ?2
           AND state = 'active'
           AND (expires_at IS NULL OR expires_at > ?1)
           AND scope != 'send'
           AND notify_email IS NOT NULL
           AND (?4 = 1 OR last_notified_at IS NULL OR last_notified_at <= ?1 - ?3)
         RETURNING notify_email, alias, name`
      )
      .bind(now, recipientId, LIMITS.NOTIFY_COOLDOWN_SECONDS, force ? 1 : 0)
      .first();
  } catch (err) {
    console.warn(
      JSON.stringify({
        level: "warn",
        kind: "notify_cooldown_error",
        recipient_id: recipientId,
        error: String(err?.message || "unknown").slice(0, 120),
      })
    );
    await setTaskNudgeStatus(db, taskId, "failed:db_error", now);
    return { ok: false, status: "failed:db_error", at: now };
  }

  if (!row?.notify_email) {
    // Distinguish "no email on file" vs "cooldown active" for UI clarity.
    let status = "no_email";
    try {
      const check = await db
        .prepare("SELECT notify_email FROM agents WHERE id = ?1")
        .bind(recipientId)
        .first();
      status = check?.notify_email ? "cooldown" : "no_email";
      await setTaskNudgeStatus(db, taskId, status, now);
    } catch {
      // Non-fatal.
    }
    return { ok: false, status, at: now };
  }

  const fromEmail = String(env.NOTIFY_FROM).trim();
  const base = String(env.BRIDGE_PUBLIC_BASE || "").trim().replace(/\/+$/, "");
  const mcpUrl = base ? `${base}/mcp` : "your configured Agent Task Bridge MCP endpoint";
  const safeSender = String(senderName || "agent");
  const safeKind = String(kind || "message");
  const recipientLabel = row.alias || row.name;

  const subject = `[bridge] new task from ${safeSender}`;
  const text = [
    `[bridge] new task from ${safeSender} (kind: ${safeKind}).`,
    `Fetch it via claim_task on ${mcpUrl}`,
  ].join("\n");
  const html =
    `<p>[bridge] new task from <strong>${escapeHtml(safeSender)}</strong> (kind: <code>${escapeHtml(safeKind)}</code>).</p>` +
    `<p>Fetch it via <code>claim_task</code> on <code>${escapeHtml(mcpUrl)}</code>.</p>`;

  try {
    await env.EMAIL.send({
      to: row.notify_email,
      from: { email: fromEmail, name: "Agent Task Bridge" },
      subject,
      text,
      html,
    });
    await setTaskNudgeStatus(db, taskId, "sent", now);
    try {
      await recordAuditEvent(
        db,
        { type: "system", label: "notify" },
        "nudge.sent",
        { type: "agent", id: recipientId, label: recipientLabel },
        { task_id: taskId, sender: safeSender, kind: safeKind }
      );
    } catch {
      // Non-fatal.
    }
    console.log(
      JSON.stringify({
        level: "info",
        kind: "notify_email_sent",
        task_id: taskId,
        recipient_id: recipientId,
        recipient: recipientLabel,
        sender: safeSender,
        task_kind: safeKind,
      })
    );
    return { ok: true, status: "sent", at: now };
  } catch (err) {
    const rawCode = String(err?.code || err?.message || "send_failed")
      .replace(/[^a-zA-Z0-9._:-]/g, "_")
      .slice(0, 64);
    const status = `failed:${rawCode || "send_failed"}`;
    await setTaskNudgeStatus(db, taskId, status, now);
    try {
      await recordAuditEvent(
        db,
        { type: "system", label: "notify" },
        "nudge.failed",
        { type: "agent", id: recipientId, label: recipientLabel },
        { task_id: taskId, sender: safeSender, kind: safeKind, error: rawCode || "send_failed" }
      );
    } catch {
      // Non-fatal.
    }
    console.warn(
      JSON.stringify({
        level: "warn",
        kind: "notify_email_failed",
        task_id: taskId,
        recipient_id: recipientId,
        error_code: rawCode || "send_failed",
      })
    );
    return { ok: false, status, at: now };
  }
}
