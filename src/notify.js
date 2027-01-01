// Shallow, zero-payload email wakeup nudges via Resend HTTP API.
// Never includes task payloads, results, or user-authored descriptions so
// email nudges cannot become a data-exfiltration or phishing vector.

import { LIMITS } from "./validation.js";
import { recordAuditEvent } from "./db.js";

const RESEND_API_URL = "https://api.resend.com/emails";
const WEBHOOK_MAX_BYTES = 65536;
const WEBHOOK_TOLERANCE_SECONDS = 300;
const RESEND_EMAIL_ID_RE = /^[0-9a-f-]{8,64}$/i;
const nowSec = () => Math.floor(Date.now() / 1000);

function sanitizeEmailId(raw) {
  return typeof raw === "string" && RESEND_EMAIL_ID_RE.test(raw) ? raw : null;
}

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

async function setTaskNudgeStatus(db, taskId, status, at = null, column = "nudge", emailId = undefined) {
  if (!taskId || !db) return;
  try {
    if (emailId !== undefined) {
      const sql =
        column === "reply"
          ? "UPDATE tasks SET reply_nudge_status = ?1, reply_nudge_at = ?2, reply_nudge_email_id = ?3 WHERE id = ?4"
          : "UPDATE tasks SET nudge_status = ?1, nudge_at = ?2, nudge_email_id = ?3 WHERE id = ?4";
      await db.prepare(sql).bind(status, at, emailId, taskId).run();
    } else {
      const sql =
        column === "reply"
          ? "UPDATE tasks SET reply_nudge_status = ?1, reply_nudge_at = ?2 WHERE id = ?3"
          : "UPDATE tasks SET nudge_status = ?1, nudge_at = ?2 WHERE id = ?3";
      await db.prepare(sql).bind(status, at, taskId).run();
    }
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

    const emailId = sanitizeEmailId(data?.id);
    await setTaskNudgeStatus(db, taskId, "sent", now, "nudge", emailId);
    try {
      await recordAuditEvent(
        db,
        { type: "system", label: "notify" },
        "nudge.sent",
        { type: "agent", id: recipientId, label: recipientLabel },
        { task_id: taskId, sender: safeSender, kind: safeKind, ...(emailId ? { email_id: emailId } : {}) }
      );
    } catch {
      // Non-fatal.
    }
    console.log(
      JSON.stringify({
        level: "info",
        kind: "notify_email_sent",
        task_id: taskId,
        email_id: emailId,
        recipient_id: recipientId,
        recipient: recipientLabel,
        sender: safeSender,
        task_kind: safeKind,
      })
    );
    return { ok: true, status: "sent", at: now, email_id: emailId };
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

    const emailId = sanitizeEmailId(data?.id);
    await setTaskNudgeStatus(db, taskId, "sent", now, "reply", emailId);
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
          ...(emailId ? { email_id: emailId } : {}),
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
        email_id: emailId,
        sender_id: senderId,
        sender: senderLabel,
        replier: safeReplier,
        task_kind: safeKind,
        task_status: safeStatus,
      })
    );
    return { ok: true, status: "sent", at: now, email_id: emailId };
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

/* ---------- Signed Resend (Svix) Delivery Webhook ---------- */

function decodeBase64Bytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function encodeBase64Bytes(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function constantTimeEqualStrings(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function readBoundedText(request, maxBytes) {
  const lenHeader = request.headers.get("Content-Length");
  if (lenHeader && Number(lenHeader) > maxBytes) return { error: "payload_too_large", status: 413 };
  const reader = request.body?.getReader();
  if (!reader) return { text: "" };
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      try {
        await reader.cancel();
      } catch {
        // Ignore cancel errors.
      }
      return { error: "payload_too_large", status: 413 };
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return { text: new TextDecoder().decode(merged) };
}

export async function verifySvixSignature({ rawBody, headers, secret, now = nowSec() }) {
  const svixId = headers.get("svix-id") || "";
  const svixTs = headers.get("svix-timestamp") || "";
  const svixSig = headers.get("svix-signature") || "";
  if (!svixId || !svixTs || !svixSig) {
    return { ok: false, status: 400, code: "missing_signature_headers" };
  }
  if (!/^\d{1,12}$/.test(svixTs)) {
    return { ok: false, status: 400, code: "invalid_timestamp" };
  }
  const ts = Number(svixTs);
  if (Math.abs(now - ts) > WEBHOOK_TOLERANCE_SECONDS) {
    return { ok: false, status: 400, code: "timestamp_out_of_range" };
  }
  const rawSecret = String(secret || "").trim();
  const keyB64 = rawSecret.startsWith("whsec_") ? rawSecret.slice(6) : rawSecret;
  if (!keyB64) {
    return { ok: false, status: 503, code: "webhook_not_configured" };
  }
  let keyBytes;
  try {
    keyBytes = decodeBase64Bytes(keyB64);
  } catch {
    return { ok: false, status: 503, code: "invalid_webhook_secret" };
  }
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signedPayload = new TextEncoder().encode(`${svixId}.${svixTs}.${rawBody}`);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, signedPayload));
  const expected = encodeBase64Bytes(mac);

  const candidates = svixSig.split(/\s+/).filter(Boolean);
  for (const token of candidates) {
    const comma = token.indexOf(",");
    if (comma === -1) continue;
    const version = token.slice(0, comma);
    const sig = token.slice(comma + 1);
    if (version === "v1" && constantTimeEqualStrings(expected, sig)) {
      return { ok: true, timestamp: ts };
    }
  }
  return { ok: false, status: 401, code: "invalid_signature" };
}

function statusRank(status) {
  if (!status || status === "sent") return 1;
  if (status === "delayed") return 2;
  if (status === "delivered") return 3;
  if (status.startsWith("bounced") || status === "complained") return 4;
  return 0;
}

function shouldTransitionNudgeStatus(current, next) {
  if (!next || current === next) return false;
  return statusRank(next) > statusRank(current);
}

/**
 * Handles signed Resend delivery webhooks (`POST /webhooks/resend`).
 * Never writes unauthenticated/invalid requests to D1.
 */
export async function handleResendWebhook(request, env, ipNorm = "unknown") {
  const secret = String(env?.RESEND_WEBHOOK_SECRET || "").trim();
  if (!secret) {
    return { status: 503, body: { code: "webhook_not_configured" } };
  }

  const read = await readBoundedText(request, WEBHOOK_MAX_BYTES);
  if (read.error) {
    return { status: read.status, body: { code: read.error } };
  }

  const verified = await verifySvixSignature({
    rawBody: read.text,
    headers: request.headers,
    secret,
  });
  if (!verified.ok) {
    console.warn(
      JSON.stringify({
        level: "warn",
        kind: "resend_webhook_rejected",
        code: verified.code,
        ip: ipNorm,
      })
    );
    return { status: verified.status, body: { code: verified.code } };
  }

  let payload;
  try {
    payload = JSON.parse(read.text);
  } catch {
    return { status: 400, body: { code: "bad_json" } };
  }
  if (!payload || typeof payload !== "object") {
    return { status: 400, body: { code: "bad_json" } };
  }

  const eventType = typeof payload.type === "string" ? payload.type : "";
  const data = payload.data && typeof payload.data === "object" ? payload.data : {};
  const emailId = sanitizeEmailId(data.email_id);
  if (!emailId) {
    return { status: 200, body: { ok: true, ignored: true } };
  }

  let nextStatus = null;
  let auditEvent = null;
  let bounceType = null;
  if (eventType === "email.sent") {
    nextStatus = "sent";
  } else if (eventType === "email.delivery_delayed") {
    nextStatus = "delayed";
    auditEvent = "nudge.delayed";
  } else if (eventType === "email.delivered") {
    nextStatus = "delivered";
    auditEvent = "nudge.delivered";
  } else if (eventType === "email.bounced") {
    const rawBounce = data?.bounce?.subType || data?.bounce?.type || "bounced";
    bounceType = sanitizeCode(rawBounce);
    nextStatus = `bounced:${bounceType}`;
    auditEvent = "nudge.bounced";
  } else if (eventType === "email.complained") {
    nextStatus = "complained";
    auditEvent = "nudge.complained";
  } else {
    return { status: 200, body: { ok: true, ignored: true } };
  }

  const eventMs = Date.parse(payload.created_at || "");
  const eventAt = Number.isFinite(eventMs) ? Math.floor(eventMs / 1000) : nowSec();

  const task = await env.DB.prepare(
    `SELECT id, sender_id, sender_name, recipient_id, recipient_name, kind,
            nudge_status, nudge_email_id,
            reply_nudge_status, reply_nudge_email_id
     FROM tasks
     WHERE nudge_email_id = ?1 OR reply_nudge_email_id = ?1
     LIMIT 1`
  )
    .bind(emailId)
    .first();

  if (!task) {
    return { status: 200, body: { ok: true, matched: false } };
  }

  const isReply = task.reply_nudge_email_id === emailId;
  const currentStatus = isReply ? task.reply_nudge_status : task.nudge_status;
  if (!shouldTransitionNudgeStatus(currentStatus, nextStatus)) {
    return {
      status: 200,
      body: { ok: true, matched: true, direction: isReply ? "reply" : "task", updated: false, status: currentStatus },
    };
  }

  await setTaskNudgeStatus(env.DB, task.id, nextStatus, eventAt, isReply ? "reply" : "nudge");

  if (auditEvent) {
    const subjectAgentId = isReply ? task.sender_id : task.recipient_id;
    const subjectLabel = isReply ? task.sender_name : task.recipient_name;
    const detail = {
      task_id: task.id,
      email_id: emailId,
      direction: isReply ? "reply" : "task",
      ...(isReply ? { replier: task.recipient_name } : { sender: task.sender_name }),
      kind: task.kind,
      ...(bounceType ? { error: bounceType } : {}),
    };
    try {
      await recordAuditEvent(
        env.DB,
        { type: "system", label: "notify" },
        auditEvent,
        { type: "agent", id: subjectAgentId, label: subjectLabel },
        detail
      );
    } catch {
      // Non-fatal.
    }
  }

  return {
    status: 200,
    body: { ok: true, matched: true, direction: isReply ? "reply" : "task", updated: true, status: nextStatus },
  };
}
