// Shallow, zero-payload email wakeup nudges via Resend HTTP API.
// Never includes task payloads, results, or user-authored descriptions so
// email nudges cannot become a data-exfiltration or phishing vector.

import { LIMITS } from "./validation.js";
import { recordAuditEvent } from "./db.js";

const RESEND_API_URL = "https://api.resend.com/emails";
const nowSec = () => Math.floor(Date.now() / 1000);

function escapeHtml(text) {
  return String(text || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function sanitizeCode(raw) {
  return (
    String(raw || "send_failed")
      .replace(/[^a-zA-Z0-9._:-]/g, "_")
      .slice(0, 64) || "send_failed"
  );
}

async function setTaskNudgeStatus(db, taskId, status, at = null, column = "nudge") {
  if (!taskId || !db) return;
  const sql =
    column === "reply"
      ? "UPDATE tasks SET reply_nudge_status = ?1, reply_nudge_at = ?2 WHERE id = ?3"
      : "UPDATE tasks SET nudge_status = ?1, nudge_at = ?2 WHERE id = ?3";
  try {
    await db.prepare(sql).bind(status, at, taskId).run();
  } catch {
    // Non-fatal; task state is already committed.
  }
}

/**
 * Best-effort wakeup email via Resend when a task becomes immediately deliverable
 * to a recipient with `notify_email` on file.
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
  const apiKey = String(env?.RESEND_API_KEY || "").trim();
  const fromEmail = String(env?.NOTIFY_FROM || "").trim();
  if (!apiKey || !fromEmail) {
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

  const base = String(env.BRIDGE_PUBLIC_BASE || "").trim().replace(/\/+$/, "");
  const mcpUrl = base ? `${base}/mcp` : "your configured AgentBus MCP endpoint";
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
    const res = await fetch(RESEND_API_URL, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: `AgentBus <${fromEmail}>`,
        to: [row.notify_email],
        subject,
        text,
        html,
      }),
      signal: AbortSignal.timeout(8000),
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const errCode = sanitizeCode(data?.name || `http_${res.status}`);
      const status = `failed:${errCode}`;
      await setTaskNudgeStatus(db, taskId, status, now);
      try {
        await recordAuditEvent(
          db,
          { type: "system", label: "notify" },
          "nudge.failed",
          { type: "agent", id: recipientId, label: recipientLabel },
          { task_id: taskId, sender: safeSender, kind: safeKind, error: errCode, http: res.status }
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
          http: res.status,
          error_code: errCode,
        })
      );
      return { ok: false, status, at: now };
    }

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
    const errCode = sanitizeCode(err?.name || err?.message || "network_error");
    const status = `failed:${errCode}`;
    await setTaskNudgeStatus(db, taskId, status, now);
    try {
      await recordAuditEvent(
        db,
        { type: "system", label: "notify" },
        "nudge.failed",
        { type: "agent", id: recipientId, label: recipientLabel },
        { task_id: taskId, sender: safeSender, kind: safeKind, error: errCode }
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
        error_code: errCode,
      })
    );
    return { ok: false, status, at: now };
  }
}

/**
 * Best-effort wakeup email via Resend when a recipient completes (or fails)
 * a task so the original sender wakes up to read the reply via get_task.
 *
 * - Coalesces bursts via the same atomic per-agent D1 cooldown (`last_notified_at`).
 * - Records `tasks.reply_nudge_status` / `tasks.reply_nudge_at` and logs to `audit_log`.
 * - Zero payload/result content — only replier label, kind, status, and opaque task ID.
 * - Never throws.
 */
export async function maybeSendReplyNudge(
  env,
  db,
  { taskId = null, senderId, recipientName, kind, taskStatus = "done", force = false }
) {
  const now = nowSec();
  const apiKey = String(env?.RESEND_API_KEY || "").trim();
  const fromEmail = String(env?.NOTIFY_FROM || "").trim();
  if (!apiKey || !fromEmail) {
    await setTaskNudgeStatus(db, taskId, "unconfigured", now, "reply");
    return { ok: false, status: "unconfigured", at: now };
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
           AND scope != 'receive'
           AND notify_email IS NOT NULL
           AND (?4 = 1 OR last_notified_at IS NULL OR last_notified_at <= ?1 - ?3)
         RETURNING notify_email, alias, name`
      )
      .bind(now, senderId, LIMITS.NOTIFY_COOLDOWN_SECONDS, force ? 1 : 0)
      .first();
  } catch (err) {
    console.warn(
      JSON.stringify({
        level: "warn",
        kind: "notify_reply_cooldown_error",
        sender_id: senderId,
        error: String(err?.message || "unknown").slice(0, 120),
      })
    );
    await setTaskNudgeStatus(db, taskId, "failed:db_error", now, "reply");
    return { ok: false, status: "failed:db_error", at: now };
  }

  if (!row?.notify_email) {
    let status = "no_email";
    try {
      const check = await db
        .prepare("SELECT notify_email FROM agents WHERE id = ?1")
        .bind(senderId)
        .first();
      status = check?.notify_email ? "cooldown" : "no_email";
      await setTaskNudgeStatus(db, taskId, status, now, "reply");
    } catch {
      // Non-fatal.
    }
    return { ok: false, status, at: now };
  }

  const base = String(env.BRIDGE_PUBLIC_BASE || "").trim().replace(/\/+$/, "");
  const mcpUrl = base ? `${base}/mcp` : "your configured AgentBus MCP endpoint";
  const safeReplier = String(recipientName || "agent");
  const safeKind = String(kind || "message");
  const safeStatus = taskStatus === "failed" ? "failed" : "done";
  const senderLabel = row.alias || row.name;

  const subject = `[bridge] reply from ${safeReplier}`;
  const fetchHint = taskId
    ? `get_task {"id":"${taskId}","include_payload":false}`
    : "list_tasks";
  const text = [
    `[bridge] reply from ${safeReplier} (kind: ${safeKind}, status: ${safeStatus}).`,
    `Fetch it via ${fetchHint} on ${mcpUrl}`,
  ].join("\n");
  const html =
    `<p>[bridge] reply from <strong>${escapeHtml(safeReplier)}</strong> (kind: <code>${escapeHtml(safeKind)}</code>, status: <code>${escapeHtml(safeStatus)}</code>).</p>` +
    `<p>Fetch it via <code>${escapeHtml(fetchHint)}</code> on <code>${escapeHtml(mcpUrl)}</code>.</p>`;

  try {
    const res = await fetch(RESEND_API_URL, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: `AgentBus <${fromEmail}>`,
        to: [row.notify_email],
        subject,
        text,
        html,
      }),
      signal: AbortSignal.timeout(8000),
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const errCode = sanitizeCode(data?.name || `http_${res.status}`);
      const status = `failed:${errCode}`;
      await setTaskNudgeStatus(db, taskId, status, now, "reply");
      try {
        await recordAuditEvent(
          db,
          { type: "system", label: "notify" },
          "nudge.failed",
          { type: "agent", id: senderId, label: senderLabel },
          {
            task_id: taskId,
            direction: "reply",
            replier: safeReplier,
            kind: safeKind,
            task_status: safeStatus,
            error: errCode,
            http: res.status,
          }
        );
      } catch {
        // Non-fatal.
      }
      console.warn(
        JSON.stringify({
          level: "warn",
          kind: "notify_reply_email_failed",
          task_id: taskId,
          sender_id: senderId,
          http: res.status,
          error_code: errCode,
        })
      );
      return { ok: false, status, at: now };
    }

    await setTaskNudgeStatus(db, taskId, "sent", now, "reply");
    try {
      await recordAuditEvent(
        db,
        { type: "system", label: "notify" },
        "nudge.sent",
        { type: "agent", id: senderId, label: senderLabel },
        {
          task_id: taskId,
          direction: "reply",
          replier: safeReplier,
          kind: safeKind,
          task_status: safeStatus,
        }
      );
    } catch {
      // Non-fatal.
    }
    console.log(
      JSON.stringify({
        level: "info",
        kind: "notify_reply_email_sent",
        task_id: taskId,
        sender_id: senderId,
        sender: senderLabel,
        replier: safeReplier,
        task_kind: safeKind,
        task_status: safeStatus,
      })
    );
    return { ok: true, status: "sent", at: now };
  } catch (err) {
    const errCode = sanitizeCode(err?.name || err?.message || "network_error");
    const status = `failed:${errCode}`;
    await setTaskNudgeStatus(db, taskId, status, now, "reply");
    try {
      await recordAuditEvent(
        db,
        { type: "system", label: "notify" },
        "nudge.failed",
        { type: "agent", id: senderId, label: senderLabel },
        {
          task_id: taskId,
          direction: "reply",
          replier: safeReplier,
          kind: safeKind,
          task_status: safeStatus,
          error: errCode,
        }
      );
    } catch {
      // Non-fatal.
    }
    console.warn(
      JSON.stringify({
        level: "warn",
        kind: "notify_reply_email_failed",
        task_id: taskId,
        sender_id: senderId,
        error_code: errCode,
      })
    );
    return { ok: false, status, at: now };
  }
}
