// Agent Task Bridge v2.1 — Cloudflare Access-protected Human Operator UI Worker.
// Protected at the Cloudflare edge by Cloudflare Access (Google IdP, AllowMe policy)
// and verified in-Worker via ctx.access.getIdentity() against env.UI_OWNER.
// Never trusts raw Cf-Access-* request headers. Shares D1 directly with the API Worker.

import html from "./index.html.txt";
import css from "./style.css.txt";
import js from "./app.js.txt";
import favicon from "./favicon.svg.txt";
import {
  LIMITS,
  isValidActionId,
  isValidAgentName,
  isValidDescription,
  isValidDigest,
  isValidEnvelopeId,
  isValidId,
  isValidScope,
  isValidTaskId,
  normalizeTrustPolicy,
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
  revokeAllExternalAgents,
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

    // Defense-in-depth: trust ONLY the runtime-verified Cloudflare Access identity.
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
    const trustGate = env.TRUST_GATE ? env.TRUST_GATE.getByName("bridge") : null;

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
            let reviewCounts = { held: 0, promotions_ready: 0 };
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
                "SELECT id, name, state, scope, enrollment, trust_mode, ceiling_rung, allow_local_ingress FROM agents"
              ).all(),
            ]);
            const byId = new Map((agentsRes.results || []).map((a) => [a.id, a]));
            const envelopes = (reviewState.envelopes || []).map((e) => {
              const ag = byId.get(e.actor);
              return {
                ...e,
                agent_name: ag?.name ?? e.actor.slice(0, 8),
                agent_state: ag?.state ?? "unknown",
                agent_enrollment: ag?.enrollment ?? null,
                agent_ceiling_rung: ag?.ceiling_rung ?? null,
              };
            });
            return json({
              held_actions: reviewState.held_actions || [],
              recent_actions: reviewState.recent_actions || [],
              envelopes,
            });
          }
          case "/api/messages": {
            const limitParam = searchParams.get("limit");
            const limit = limitParam ? Number(limitParam) : 80;
            if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
              return reject(400, "invalid_limit");
            }
            const tasks = await listAdminMessages(env.DB, { limit });
            return json({ tasks });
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
            scope,
            target_agent_id = null,
            trust_mode,
            ceiling_rung,
            allow_local_ingress,
          } = body;
          const allowed = Object.keys(body).every((k) =>
            ["scope", "target_agent_id", "trust_mode", "ceiling_rung", "allow_local_ingress"].includes(k)
          );
          if (!allowed || !isValidScope(scope)) return reject(400, "invalid_request");
          if (scope === "send" ? !isValidId(target_agent_id) : target_agent_id !== null) {
            return reject(400, "invalid_request");
          }
          const trust = normalizeTrustPolicy({ trust_mode, ceiling_rung, allow_local_ingress });
          if (!trust) return reject(400, "invalid_trust_policy");
          const created = await createInvite(
            env.DB,
            {
              scope,
              targetAgentId: target_agent_id,
              trustMode: trust.trustMode,
              ceilingRung: trust.ceilingRung,
              allowLocalIngress: trust.allowLocalIngress,
            },
            actor
          );
          if (!created) return reject(409, "invite_unavailable");
          return json(
            {
              id: created.id,
              scope: created.scope,
              target_agent_id: created.target_agent_id,
              trust_mode: created.trust_mode,
              ceiling_rung: created.ceiling_rung,
              allow_local_ingress: created.allow_local_ingress,
              expires_at: created.expires_at,
              link: `${base}/p/${created.id}#${created.secret}`,
            },
            201
          );
        }

        case "/api/mint": {
          const {
            name,
            description,
            scope,
            target_agent_id = null,
            ttl_days = null,
            trust_mode,
            ceiling_rung,
            allow_local_ingress,
          } = body;
          const allowed = Object.keys(body).every((k) =>
            [
              "name",
              "description",
              "scope",
              "target_agent_id",
              "ttl_days",
              "trust_mode",
              "ceiling_rung",
              "allow_local_ingress",
            ].includes(k)
          );
          if (
            !allowed ||
            !isValidAgentName(name) ||
            !isValidDescription(description) ||
            !isValidScope(scope)
          ) {
            return reject(400, "invalid_request");
          }
          if (scope === "send" ? !isValidId(target_agent_id) : target_agent_id !== null) {
            return reject(400, "invalid_request");
          }
          const trust = normalizeTrustPolicy({ trust_mode, ceiling_rung, allow_local_ingress });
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
              name,
              description: description.trim(),
              scope,
              targetAgentId: target_agent_id,
              ttlSeconds,
              trustMode: trust.trustMode,
              ceilingRung: trust.ceilingRung,
              allowLocalIngress: trust.allowLocalIngress,
            },
            actor
          );
          if (!created) return reject(409, "mint_unavailable");
          return json(
            {
              id: created.id,
              name: created.name,
              description: created.description,
              scope: created.scope,
              target_agent_id: created.target_agent_id,
              trust_mode: created.trust_mode,
              ceiling_rung: created.ceiling_rung,
              allow_local_ingress: created.allow_local_ingress,
              expires_at: created.expires_at,
              mcp_url: base + "/mcp",
              token: created.token,
            },
            201
          );
        }

        case "/api/rotate-token": {
          const { id } = body;
          if (Object.keys(body).length !== 1 || !isValidId(id)) return reject(400, "invalid_request");
          const rotated = await rotateAgentToken(env.DB, id, actor);
          if (!rotated) return reject(409, "rotate_unavailable");
          return json(
            {
              id: rotated.id,
              name: rotated.name,
              scope: rotated.scope,
              expires_at: rotated.expires_at,
              mcp_url: base + "/mcp",
              token: rotated.token,
            },
            200
          );
        }

        case "/api/revoke": {
          const { id } = body;
          if (Object.keys(body).length !== 1 || !isValidId(id)) return reject(400, "invalid_request");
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

        case "/api/revoke-all-external": {
          if (Object.keys(body).length !== 0) return reject(400, "invalid_request");
          const summary = await revokeAllExternalAgents(env.DB, actor);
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
          if (Object.keys(body).length !== 1 || !isValidId(id)) return reject(400, "invalid_request");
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

        case "/api/update-scope": {
          const {
            id,
            scope,
            target_agent_id = null,
            trust_mode,
            ceiling_rung,
            allow_local_ingress,
          } = body;
          const allowed = Object.keys(body).every((k) =>
            ["id", "scope", "target_agent_id", "trust_mode", "ceiling_rung", "allow_local_ingress"].includes(k)
          );
          if (!allowed || !isValidId(id) || !isValidScope(scope)) return reject(400, "invalid_request");
          if (scope === "send" ? !isValidId(target_agent_id) || target_agent_id === id : target_agent_id !== null) {
            return reject(400, "invalid_request");
          }
          let trustMode = null;
          let ceilingRung = null;
          let allowLocal = null;
          if (trust_mode !== undefined || ceiling_rung !== undefined || allow_local_ingress !== undefined) {
            const existing = await env.DB.prepare(
              "SELECT trust_mode, ceiling_rung, allow_local_ingress FROM agents WHERE id = ?1"
            )
              .bind(id)
              .first();
            if (!existing) return reject(409, "scope_update_failed");
            const trust = normalizeTrustPolicy(
              { trust_mode, ceiling_rung, allow_local_ingress },
              {
                trust_mode: existing.trust_mode,
                ceiling_rung: existing.ceiling_rung,
                allow_local_ingress: Boolean(existing.allow_local_ingress),
              }
            );
            if (!trust) return reject(400, "invalid_trust_policy");
            trustMode = trust.trustMode;
            ceilingRung = trust.ceilingRung;
            allowLocal = trust.allowLocalIngress;
          }
          const updated = await updateAgentScope(
            env.DB,
            id,
            {
              scope,
              targetAgentId: target_agent_id,
              trustMode,
              ceilingRung,
              allowLocalIngress: allowLocal,
            },
            actor
          );
          if (!updated) return reject(409, "scope_update_failed");
          if (trustGate) {
            try {
              await trustGate.onAgentPolicyChanged(id, email);
            } catch {
              // Best-effort in-flight tightening; TrustGate also re-checks live grant on dispatch.
            }
          }
          return json({ agent: updated }, 200);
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

        case "/api/review/veto": {
          if (!trustGate) return reject(503, "trust_gate_unavailable");
          const { id, reason = "vetoed" } = body;
          const allowed = Object.keys(body).every((k) => k === "id" || k === "reason");
          if (!allowed || !isValidActionId(id) || typeof reason !== "string" || reason.length > 200) {
            return reject(400, "invalid_request");
          }
          try {
            const res = await trustGate.vetoAction(id, email, reason.trim() || "vetoed");
            return json(res, 200);
          } catch {
            return reject(409, "veto_failed");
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
