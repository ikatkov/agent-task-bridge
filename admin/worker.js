// AgentBus v3 — Cloudflare Access-protected Human Operator UI Worker.
// Protected at the Cloudflare edge by Cloudflare Access (Google IdP, AllowMe policy)
// and verified in-Worker via ctx.access.getIdentity() against env.UI_OWNER.
// Never trusts raw Cf-Access-* request headers. Shares D1 and TrustGate DO with the API Worker.

import html from "./index.html.txt";
import css from "./style.css.txt";
import js from "./app.js.txt";
import favicon from "./favicon.svg.txt";
import {
  LIMITS,
  isValidActionId,
  isValidAgentId,
  isValidAlias,
  isValidDescription,
  isValidDigest,
  isValidDisplayName,
  isValidEnvelopeId,
  isValidInviteId,
  isValidScope,
  isValidTaskId,
  isValidTrustLevel,
  isValidTrustWindow,
  normalizeAlias,
  normalizeNotifyEmail,
  normalizeTrustSettings,
  readBoundedJson,
} from "../src/validation.js";
import {
  adminCancelTask,
  cancelInvite,
  createInvite,
  getAdminTask,
  listAdminMessages,
  listAdminState,
  listAuditLog,
  mintAgent,
  revokeAgent,
  revokeAllAgents,
  rotateAgentToken,
  updateAgentScope,
} from "../src/db.js";

const SECURITY_HEADERS = {
  "Cache-Control": "private, no-store",
  "Content-Security-Policy":
    "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; require-trusted-types-for 'script'",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Cross-Origin-Opener-Policy": "same-origin",
};

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8" },
  });

const asset = (body, mime) =>
  new Response(body, {
    status: 200,
    headers: { ...SECURITY_HEADERS, "Content-Type": `${mime}; charset=utf-8` },
  });

const reject = (status, code = undefined) =>
  code ? json({ code }, status) : new Response(null, { status, headers: SECURITY_HEADERS });

function checkCsrf(request, origin) {
  if (request.headers.get("Origin") !== origin) return false;
  const contentType = (request.headers.get("Content-Type") || "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") return false;
  const secFetchSite = request.headers.get("Sec-Fetch-Site");
  if (secFetchSite !== null && secFetchSite !== "same-origin") return false;
  return true;
}

function requirePublicBase(env) {
  const raw = (env.BRIDGE_PUBLIC_BASE || "").trim().replace(/\/+$/, "");
  if (!/^https:\/\/[A-Za-z0-9.-]+(?::[0-9]+)?$/.test(raw)) return null;
  return raw;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const { pathname, origin, searchParams } = url;

    const owner = (env.UI_OWNER || "").trim().toLowerCase();
    let email = null;
    try {
      const identity = await ctx.access?.getIdentity();
      email = typeof identity?.email === "string" ? identity.email.trim().toLowerCase() : null;
    } catch {
      return reject(503, "access_unavailable");
    }
    if (!owner || !email || email !== owner) {
      return reject(403, "forbidden");
    }

    const actor = { type: "admin", label: email };
    const trustGate = env.TRUST_GATE ? env.TRUST_GATE.getByName("bridge-v3") : null;

    if (request.method === "GET") {
      try {
        switch (pathname) {
          case "/":
            return asset(html, "text/html");
          case "/style.css":
            return asset(css, "text/css");
          case "/app.js":
            return asset(js, "text/javascript");
          case "/favicon.svg":
            return asset(favicon, "image/svg+xml");
          case "/api/state": {
            const base = requirePublicBase(env);
            if (!base) return reject(500, "bridge_base_unconfigured");
            const state = await listAdminState(env.DB);
            let reviewCounts = {
              held: 0,
              needs_approval: 0,
              queued: 0,
              promotions_ready: 0,
              suggestions_by_agent: {},
            };
            if (trustGate) {
              try {
                reviewCounts = await trustGate.getReviewSummary();
              } catch {
                // Keep state & emergency revoke available even if TrustGate is transiently unreachable.
              }
            }
            return json({
              owner: email,
              bridge_base: base,
              mcp_url: base + "/mcp",
              repo_url: (env.REPO_URL || "").trim() || null,
              build_sha: (env.BUILD_SHA || "").trim() || null,
              review_counts: reviewCounts,
              ...state,
            });
          }
          case "/api/review": {
            if (!trustGate) return reject(503, "trust_gate_unavailable");
            const [reviewState, agentsRes] = await Promise.all([
              trustGate.listReviewState(),
              env.DB.prepare(
                "SELECT id, alias, name, state, scope, enrollment, trust_level, trust_window_seconds, trust_revision FROM agents"
              ).all(),
            ]);
            const byId = new Map((agentsRes.results || []).map((a) => [a.id, a]));
            const envelopes = (reviewState.envelopes || []).map((e) => {
              const ag = byId.get(e.actor);
              return {
                ...e,
                agent_name: ag ? ag.alias || ag.name : e.actor.slice(0, 8),
                agent_state: ag?.state ?? "unknown",
                agent_enrollment: ag?.enrollment ?? null,
                window_seconds: ag?.trust_window_seconds ?? 43200,
              };
            });
            return json({
              held_actions: reviewState.held_actions || [],
              recent_actions: reviewState.recent_actions || [],
              envelopes,
            });
          }
          case "/api/trust": {
            if (!trustGate) return reject(503, "trust_gate_unavailable");
            const agentId = searchParams.get("agent_id") || "";
            if (!isValidAgentId(agentId)) return reject(400, "invalid_agent_id");
            const view = await trustGate.getAgentTrustView(agentId);
            if (!view) return reject(404, "agent_not_found");
            return json(view);
          }
          case "/api/action-explanation": {
            if (!trustGate) return reject(503, "trust_gate_unavailable");
            const id = searchParams.get("id") || "";
            if (!isValidActionId(id)) return reject(400, "invalid_action_id");
            const explanation = await trustGate.getActionExplanation(id);
            if (!explanation) return reject(404, "action_not_found");
            return json(explanation);
          }
          case "/api/messages": {
            const limitParam = searchParams.get("limit");
            const limit = limitParam ? Number(limitParam) : 80;
            if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
              return reject(400, "invalid_limit");
            }
            const tasks = await listAdminMessages(env.DB, { limit });
            let heldActions = [];
            if (trustGate) {
              const actionIds = tasks
                .map((t) => t.trust_action_id)
                .filter((id) => typeof id === "string" && isValidActionId(id));
              if (actionIds.length > 0) {
                try {
                  const flags = await trustGate.getActionFlags(actionIds);
                  for (const t of tasks) {
                    if (t.trust_action_id && flags[t.trust_action_id]) {
                      t.trust = flags[t.trust_action_id];
                    }
                  }
                } catch {
                  // Non-fatal: still render messages even if TrustGate enrichment fails.
                }
              }
              try {
                const reviewState = await trustGate.listReviewState();
                heldActions = reviewState?.held_actions || [];
              } catch {
                // Non-fatal: still render D1 messages if TrustGate is unavailable.
              }
            }
            return json({ tasks, held_actions: heldActions });
          }
          case "/api/task": {
            const id = searchParams.get("id") || "";
            if (!isValidTaskId(id)) return reject(400, "invalid_task_id");
            const task = await getAdminTask(env.DB, id);
            if (!task) return reject(404, "task_not_found");
            return json({ task });
          }
          case "/api/audit": {
            const beforeParam = searchParams.get("before");
            const limitParam = searchParams.get("limit");
            let beforeId = null;
            if (beforeParam !== null && beforeParam !== "") {
              const parsedBefore = Number(beforeParam);
              if (!Number.isInteger(parsedBefore) || parsedBefore < 1) return reject(400, "invalid_cursor");
              beforeId = parsedBefore;
            }
            const limit = limitParam ? Number(limitParam) : 100;
            if (!Number.isInteger(limit) || limit < 1 || limit > 200) return reject(400, "invalid_limit");
            const events = await listAuditLog(env.DB, { beforeId, limit });
            const nextBefore = events.length === limit ? events[events.length - 1].id : null;
            return json({ events, next_before: nextBefore });
          }
          default:
            return reject(404);
        }
      } catch {
        return reject(500, "internal_error");
      }
    }

    if (request.method !== "POST") {
      return reject(405);
    }

    if (!checkCsrf(request, origin)) {
      return reject(403, "csrf_rejected");
    }

    const parsed = await readBoundedJson(request, LIMITS.ADMIN_BODY);
    if (parsed.error) return reject(parsed.status, parsed.error);
    const body = parsed.body;
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return reject(400, "invalid_request");
    }

    const base = requirePublicBase(env);
    if (!base) return reject(500, "bridge_base_unconfigured");

    try {
      switch (pathname) {
        case "/api/invite": {
          const {
            alias,
            scope,
            target_agent_id = null,
            trust_level,
            trust_window_seconds,
          } = body;
          const allowed = Object.keys(body).every((k) =>
            ["alias", "scope", "target_agent_id", "trust_level", "trust_window_seconds"].includes(k)
          );
          const aliasNorm = normalizeAlias(alias);
          if (!allowed || !isValidScope(scope) || !aliasNorm.ok) return reject(400, "invalid_request");
          if (scope === "send" ? !isValidAgentId(target_agent_id) : target_agent_id !== null) {
            return reject(400, "invalid_request");
          }
          const trust = normalizeTrustSettings({ trust_level, trust_window_seconds });
          if (!trust) return reject(400, "invalid_trust_policy");
          const created = await createInvite(
            env.DB,
            {
              alias: aliasNorm.alias,
              scope,
              targetAgentId: target_agent_id,
              trustLevel: trust.trustLevel,
              trustWindowSeconds: trust.trustWindowSeconds,
            },
            actor
          );
          if (!created) return reject(409, "invite_unavailable");
          return json(
            {
              id: created.id,
              alias: created.alias ?? null,
              scope: created.scope,
              target_agent_id: created.target_agent_id,
              trust_level: created.trust_level,
              trust_window_seconds: created.trust_window_seconds,
              expires_at: created.expires_at,
              link: `${base}/p/${created.id}#${created.secret}`,
            },
            201
          );
        }

        case "/api/mint": {
          const {
            alias,
            name,
            description,
            scope,
            target_agent_id = null,
            ttl_days = null,
            trust_level,
            trust_window_seconds,
            notify_email,
          } = body;
          const allowed = Object.keys(body).every((k) =>
            [
              "alias",
              "name",
              "description",
              "scope",
              "target_agent_id",
              "ttl_days",
              "trust_level",
              "trust_window_seconds",
              "notify_email",
            ].includes(k)
          );
          const hasAliasKey = Object.prototype.hasOwnProperty.call(body, "alias");
          const aliasNorm = hasAliasKey
            ? normalizeAlias(alias)
            : typeof name === "string" && isValidAlias(name.trim().toLowerCase())
            ? { ok: true, alias: name.trim().toLowerCase() }
            : { ok: true, alias: null };
          const emailNorm = normalizeNotifyEmail(notify_email);
          if (
            !allowed ||
            !isValidDisplayName(name) ||
            !isValidDescription(description) ||
            !isValidScope(scope) ||
            !aliasNorm.ok ||
            !emailNorm.ok
          ) {
            return reject(400, "invalid_request");
          }
          if (scope === "send" ? !isValidAgentId(target_agent_id) : target_agent_id !== null) {
            return reject(400, "invalid_request");
          }
          const trust = normalizeTrustSettings({ trust_level, trust_window_seconds });
          if (!trust) return reject(400, "invalid_trust_policy");
          let ttlSeconds = null;
          if (ttl_days !== null && ttl_days !== "") {
            if (typeof ttl_days !== "number" || !Number.isInteger(ttl_days) || ttl_days < 1 || ttl_days > 365) {
              return reject(400, "invalid_ttl");
            }
            ttlSeconds = ttl_days * 86400;
          }
          const created = await mintAgent(
            env.DB,
            {
              alias: aliasNorm.alias,
              name: name.trim(),
              description: description.trim(),
              scope,
              targetAgentId: target_agent_id,
              ttlSeconds,
              trustLevel: trust.trustLevel,
              trustWindowSeconds: trust.trustWindowSeconds,
              notifyEmail: emailNorm.email,
            },
            actor
          );
          if (!created) return reject(409, "mint_unavailable");
          return json(
            {
              id: created.id,
              alias: created.alias ?? null,
              name: created.name,
              description: created.description,
              scope: created.scope,
              target_agent_id: created.target_agent_id,
              trust_level: created.trust_level,
              trust_window_seconds: created.trust_window_seconds,
              notify_email: created.notify_email ?? null,
              cred_epoch: created.cred_epoch ?? 1,
              expires_at: created.expires_at,
              mcp_url: base + "/mcp",
              token: created.token,
            },
            201
          );
        }

        case "/api/rotate-token": {
          const { id } = body;
          if (Object.keys(body).length !== 1 || !isValidAgentId(id)) return reject(400, "invalid_request");
          const rotated = await rotateAgentToken(env.DB, id, actor);
          if (!rotated) return reject(409, "rotate_unavailable");
          return json(
            {
              id: rotated.id,
              alias: rotated.alias ?? null,
              name: rotated.name,
              scope: rotated.scope,
              cred_epoch: rotated.cred_epoch,
              expires_at: rotated.expires_at,
              mcp_url: base + "/mcp",
              token: rotated.token,
            },
            200
          );
        }

        case "/api/revoke": {
          const { id } = body;
          if (Object.keys(body).length !== 1 || !isValidAgentId(id)) return reject(400, "invalid_request");
          const revoked = await revokeAgent(env.DB, id, actor);
          if (!revoked) return reject(409, "not_revocable");
          if (trustGate) {
            try {
              await trustGate.onAgentRevoked(id, email);
            } catch {
              // Revocation already committed in D1; TrustGate re-checks live grant before dispatch.
            }
          }
          return json(revoked, 200);
        }

        case "/api/revoke-all":
        case "/api/revoke-all-external": {
          if (Object.keys(body).length !== 0) return reject(400, "invalid_request");
          const summary = await revokeAllAgents(env.DB, actor);
          if (trustGate && Array.isArray(summary.revoked_ids)) {
            for (const revokedId of summary.revoked_ids) {
              try {
                await trustGate.onAgentRevoked(revokedId, email);
              } catch {
                // Best-effort cleanup of held actions.
              }
            }
          }
          return json(
            { revoked_agents: summary.revoked_agents, cancelled_invites: summary.cancelled_invites },
            200
          );
        }

        case "/api/cancel-invite": {
          const { id } = body;
          if (Object.keys(body).length !== 1 || !isValidInviteId(id)) return reject(400, "invalid_request");
          const cancelled = await cancelInvite(env.DB, id, actor);
          if (!cancelled) return reject(409, "invite_not_found");
          return json({ id: cancelled.id, state: "cancelled" }, 200);
        }

        case "/api/cancel-task": {
          const { id } = body;
          if (Object.keys(body).length !== 1 || !isValidTaskId(id)) return reject(400, "invalid_request");
          const cancelled = await adminCancelTask(env.DB, id, actor);
          if (!cancelled) return reject(409, "task_not_cancellable");
          return json({ task: cancelled }, 200);
        }

        case "/api/nudge-task": {
          if (!trustGate) return reject(503, "trust_gate_unavailable");
          const { id, target = "recipient" } = body;
          const allowedKeys = Object.keys(body).every((k) => k === "id" || k === "target");
          if (
            !allowedKeys ||
            !isValidTaskId(id) ||
            isValidActionId(id) ||
            (target !== "recipient" && target !== "sender")
          ) {
            return reject(400, "invalid_request");
          }
          const res = await trustGate.nudgeTask(id, target);
          if (!res.ok && (res.status === "task_not_pending" || res.status === "task_not_completed" || res.status === "task_not_found")) {
            return reject(409, res.status);
          }
          return json(res, 200);
        }

        case "/api/update-scope": {
          const {
            id,
            scope,
            target_agent_id = null,
            trust_level,
            trust_window_seconds,
            alias,
            notify_email,
          } = body;
          const allowed = Object.keys(body).every((k) =>
            ["id", "scope", "target_agent_id", "trust_level", "trust_window_seconds", "alias", "notify_email"].includes(k)
          );
          const hasAliasKey = Object.prototype.hasOwnProperty.call(body, "alias");
          const aliasNorm = hasAliasKey ? normalizeAlias(alias) : { ok: true, alias: undefined };
          const hasEmailKey = Object.prototype.hasOwnProperty.call(body, "notify_email");
          const emailNorm = hasEmailKey ? normalizeNotifyEmail(notify_email) : { ok: true, email: undefined };
          if (!allowed || !isValidAgentId(id) || !isValidScope(scope) || !aliasNorm.ok || !emailNorm.ok) {
            return reject(400, "invalid_request");
          }
          if (scope === "send" ? !isValidAgentId(target_agent_id) || target_agent_id === id : target_agent_id !== null) {
            return reject(400, "invalid_request");
          }
          let trustLevel = null;
          let trustWindowSeconds = null;
          if (trust_level !== undefined || trust_window_seconds !== undefined) {
            const existing = await env.DB.prepare(
              "SELECT trust_level, trust_window_seconds FROM agents WHERE id = ?1"
            )
              .bind(id)
              .first();
            if (!existing) return reject(409, "scope_update_failed");
            const trust = normalizeTrustSettings(
              { trust_level, trust_window_seconds },
              {
                trust_level: existing.trust_level,
                trust_window_seconds: existing.trust_window_seconds,
              }
            );
            if (!trust) return reject(400, "invalid_trust_policy");
            trustLevel = trust.trustLevel;
            trustWindowSeconds = trust.trustWindowSeconds;
          }
          const updated = await updateAgentScope(
            env.DB,
            id,
            {
              scope,
              targetAgentId: target_agent_id,
              trustLevel,
              trustWindowSeconds,
              alias: hasAliasKey ? aliasNorm.alias : undefined,
              notifyEmail: hasEmailKey ? emailNorm.email : undefined,
            },
            actor
          );
          if (!updated) return reject(409, "scope_update_failed");
          if (trustGate) {
            try {
              await trustGate.onAgentPolicyChanged(id, email);
            } catch {
              // Best-effort sync; TrustGate re-checks live grant on dispatch.
            }
          }
          return json({ agent: updated }, 200);
        }

        case "/api/trust/set-level": {
          if (!trustGate) return reject(503, "trust_gate_unavailable");
          const {
            agent_id,
            trust_level,
            trust_window_seconds,
            expected_revision,
            source = "settings_review",
            reason = null,
            related_action_id = null,
          } = body;
          const allowed = Object.keys(body).every((k) =>
            [
              "agent_id",
              "trust_level",
              "trust_window_seconds",
              "expected_revision",
              "source",
              "reason",
              "related_action_id",
            ].includes(k)
          );
          if (!allowed || !isValidAgentId(agent_id) || !isValidTrustLevel(trust_level)) {
            return reject(400, "invalid_request");
          }
          if (trust_window_seconds !== undefined && !isValidTrustWindow(trust_window_seconds)) {
            return reject(400, "invalid_trust_window");
          }
          if (
            expected_revision !== undefined &&
            (!Number.isInteger(expected_revision) || expected_revision < 0)
          ) {
            return reject(400, "invalid_request");
          }
          if (
            typeof source !== "string" ||
            !["settings_review", "action_review", "suggestion", "agent_row"].includes(source)
          ) {
            return reject(400, "invalid_request");
          }
          if (reason !== null && (typeof reason !== "string" || reason.length > 500)) {
            return reject(400, "invalid_request");
          }
          if (related_action_id !== null && !isValidActionId(related_action_id)) {
            return reject(400, "invalid_request");
          }
          try {
            const view = await trustGate.setAgentTrustLevel(
              agent_id,
              {
                trustLevel: trust_level,
                trustWindowSeconds: trust_window_seconds,
                expectedRevision: expected_revision,
                source,
                reason: reason ? reason.trim() || undefined : undefined,
                relatedActionId: related_action_id || undefined,
              },
              email
            );
            return json(view, 200);
          } catch (err) {
            const msg = err instanceof Error ? err.message : "";
            if (msg.includes("revision_conflict")) return reject(409, "revision_conflict");
            if (msg.includes("agent_not_found")) return reject(404, "agent_not_found");
            return reject(409, "set_level_failed");
          }
        }

        case "/api/review/approve": {
          if (!trustGate) return reject(503, "trust_gate_unavailable");
          const { id, expected_digest } = body;
          const allowed = Object.keys(body).every((k) => k === "id" || k === "expected_digest");
          if (!allowed || !isValidActionId(id) || !isValidDigest(expected_digest)) {
            return reject(400, "invalid_request");
          }
          try {
            const res = await trustGate.approveAction(id, email, expected_digest);
            return json(res, 200);
          } catch (err) {
            const msg = err instanceof Error ? err.message : "";
            if (msg.includes("digest_mismatch")) return reject(409, "digest_mismatch");
            if (msg.includes("Unknown action")) return reject(404, "action_not_found");
            return reject(409, "approve_failed");
          }
        }

        case "/api/review/release": {
          if (!trustGate) return reject(503, "trust_gate_unavailable");
          const { id, expected_digest } = body;
          const allowed = Object.keys(body).every((k) => k === "id" || k === "expected_digest");
          if (!allowed || !isValidActionId(id) || !isValidDigest(expected_digest)) {
            return reject(400, "invalid_request");
          }
          try {
            const res = await trustGate.releaseAction(id, email, expected_digest);
            return json(res, 200);
          } catch (err) {
            const msg = err instanceof Error ? err.message : "";
            if (msg.includes("digest_mismatch")) return reject(409, "digest_mismatch");
            if (msg.includes("Unknown action")) return reject(404, "action_not_found");
            return reject(409, "release_failed");
          }
        }

        case "/api/review/reject": {
          if (!trustGate) return reject(503, "trust_gate_unavailable");
          const { id, reason = "rejected" } = body;
          const allowed = Object.keys(body).every((k) => k === "id" || k === "reason");
          if (!allowed || !isValidActionId(id) || typeof reason !== "string" || reason.length > 200) {
            return reject(400, "invalid_request");
          }
          try {
            const res = await trustGate.rejectAction(id, email, reason.trim() || "rejected");
            return json(res, 200);
          } catch {
            return reject(409, "reject_failed");
          }
        }

        case "/api/review/stop":
        case "/api/review/veto": {
          if (!trustGate) return reject(503, "trust_gate_unavailable");
          const { id, reason = "stopped" } = body;
          const allowed = Object.keys(body).every((k) => k === "id" || k === "reason");
          if (!allowed || !isValidActionId(id) || typeof reason !== "string" || reason.length > 200) {
            return reject(400, "invalid_request");
          }
          try {
            const res = await trustGate.stopAction(id, email, reason.trim() || "stopped");
            return json(res, 200);
          } catch (err) {
            const msg = err instanceof Error ? err.message : "";
            if (msg.includes("too_late")) return reject(409, "too_late");
            return reject(409, "stop_failed");
          }
        }

        case "/api/review/should-have-asked": {
          if (!trustGate) return reject(503, "trust_gate_unavailable");
          const { id, reason = null } = body;
          const allowed = Object.keys(body).every((k) => k === "id" || k === "reason");
          if (
            !allowed ||
            !isValidActionId(id) ||
            (reason !== null && (typeof reason !== "string" || reason.length > 200))
          ) {
            return reject(400, "invalid_request");
          }
          try {
            const res = await trustGate.shouldHaveAsked(
              id,
              email,
              reason ? reason.trim() || undefined : undefined
            );
            return json(res, 200);
          } catch (err) {
            const msg = err instanceof Error ? err.message : "";
            if (msg.includes("cannot_say_should_have_asked")) {
              return reject(422, "cannot_say_should_have_asked");
            }
            if (msg.includes("Unknown action")) return reject(404, "action_not_found");
            return reject(409, "should_have_asked_failed");
          }
        }

        case "/api/trust/graduate": {
          if (!trustGate) return reject(503, "trust_gate_unavailable");
          const { envelope_id } = body;
          if (Object.keys(body).length !== 1 || !isValidEnvelopeId(envelope_id)) {
            return reject(400, "invalid_request");
          }
          try {
            const res = await trustGate.confirmStepUp(envelope_id, email);
            return json(res, 200);
          } catch {
            return reject(409, "graduate_failed");
          }
        }

        case "/api/trust/step-down": {
          if (!trustGate) return reject(503, "trust_gate_unavailable");
          const { envelope_id, reason = "manual_step_down" } = body;
          const allowed = Object.keys(body).every((k) => k === "envelope_id" || k === "reason");
          if (!allowed || !isValidEnvelopeId(envelope_id) || typeof reason !== "string" || reason.length > 200) {
            return reject(400, "invalid_request");
          }
          try {
            const res = await trustGate.stepDown(envelope_id, email, reason.trim() || "manual_step_down");
            return json(res, 200);
          } catch {
            return reject(409, "step_down_failed");
          }
        }

        case "/api/trust/block": {
          if (!trustGate) return reject(503, "trust_gate_unavailable");
          const { envelope_id, blocked, reason } = body;
          const allowed = Object.keys(body).every((k) => k === "envelope_id" || k === "blocked" || k === "reason");
          if (
            !allowed ||
            !isValidEnvelopeId(envelope_id) ||
            typeof blocked !== "boolean" ||
            (reason !== undefined && (typeof reason !== "string" || reason.length > 200))
          ) {
            return reject(400, "invalid_request");
          }
          try {
            const res = await trustGate.setBlocked(envelope_id, blocked, email, reason);
            return json(res, 200);
          } catch {
            return reject(409, "block_failed");
          }
        }

        default:
          return reject(404);
      }
    } catch {
      return reject(500, "internal_error");
    }
  },
};
