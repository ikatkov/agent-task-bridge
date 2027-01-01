// Shallow, zero-payload email wakeup nudges via Cloudflare Email Service.
// Never includes task payloads, results, or user-authored descriptions so
// email nudges cannot become a data-exfiltration or phishing vector.

import { LIMITS } from "./validation.js";

const nowSec = () => Math.floor(Date.now() / 1000);

function escapeHtml(text) {
  return String(text || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

/**
 * Best-effort wakeup email when a task becomes immediately deliverable to
 * a recipient with `notify_email` on file.
 *
 * - Coalesces bursts via an atomic per-recipient D1 cooldown (`last_notified_at`).
 * - `claimTaskAtomic` clears `last_notified_at` when an inbox drains, so the
 *   next task after a quiet period wakes the agent immediately.
 * - Never throws; delivery errors are logged with error code only (no PII).
 */
export async function maybeSendTaskNudge(
  env,
  db,
  { recipientId, senderName, kind, notBefore = null }
) {
  if (!env?.EMAIL || !env?.NOTIFY_FROM) return false;

  const now = nowSec();
  if (typeof notBefore === "number" && notBefore > now + 30) {
    // Future-scheduled task — do not wake the recipient prematurely.
    return false;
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
           AND (last_notified_at IS NULL OR last_notified_at <= ?1 - ?3)
         RETURNING notify_email, name`
      )
      .bind(now, recipientId, LIMITS.NOTIFY_COOLDOWN_SECONDS)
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
    return false;
  }

  if (!row?.notify_email) return false;

  const fromEmail = String(env.NOTIFY_FROM).trim();
  const base = String(env.BRIDGE_PUBLIC_BASE || "").trim().replace(/\/+$/, "");
  const mcpUrl = base ? `${base}/mcp` : "your configured Agent Task Bridge MCP endpoint";
  const safeSender = String(senderName || "agent");
  const safeKind = String(kind || "message");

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
    console.log(
      JSON.stringify({
        level: "info",
        kind: "notify_email_sent",
        recipient_id: recipientId,
        recipient: row.name,
        sender: safeSender,
        task_kind: safeKind,
      })
    );
    return true;
  } catch (err) {
    console.warn(
      JSON.stringify({
        level: "warn",
        kind: "notify_email_failed",
        recipient_id: recipientId,
        error_code: String(err?.code || "send_failed"),
      })
    );
    return false;
  }
}
