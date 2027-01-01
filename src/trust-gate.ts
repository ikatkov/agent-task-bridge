// TrustGate Durable Object — hosts the generic Progressive Trust Engine (src/trust/core/)
// for AgentBus with SQLite persistence, exact alarm()-driven wait_then_act timers,
// per-agent 4-step trust levels (always_ask, wait_then_act, accept_most, autonomous),
// Release now / Stop / Should have asked me, and live D1 agent projection.

import { DurableObject } from "cloudflare:workers";
import {
  AUTOMATIC_APPROVAL_SOURCES,
  PreconditionRefusedError,
  SqlTrustStore,
  TrustEngine,
  type Action,
  type Grant,
  type LearnedPatternSummary,
  type Rung,
  type TrustEnvelope,
} from "./trust/core/index.ts";
import {
  bridgeRules,
  createBridgeAdapter,
  isBridgeAgentReachable,
  type BridgeAgentRecord,
  type BridgeBackend,
  type BridgeTaskRecord,
} from "./trust/bridge-adapter.ts";
import {
  postTaskAtomic,
  recordAuditEvent,
  resolveRecipientByRef,
  syncAgentTrustInDb,
} from "./db.js";
import { maybeSendReplyNudge, maybeSendTaskNudge } from "./notify.js";
import { LIMITS, TRUST_WINDOWS } from "./validation.js";

interface TrustGateEnv {
  DB: D1Database;
  RESEND_API_KEY?: string;
  NOTIFY_FROM?: string;
  BRIDGE_PUBLIC_BASE?: string;
  TRUST_TEST_WAIT_SECONDS?: string;
  TRUST_PROMOTE_AFTER?: string;
  TRUST_ACCEPT_MOST_PROMOTE_AFTER?: string;
  TRUST_ACCEPT_MOST_MIN_SPAN_SECONDS?: string;
  TRUST_FAMILIARITY_EXAMPLES?: string;
}

interface RawAgentRow {
  id: string;
  alias: string | null;
  name: string;
  scope: "send" | "receive" | "exchange";
  target_agent_id: string | null;
  enrollment: "invite" | "mint";
  state: "pending" | "active" | "revoked";
  expires_at: number | null;
  created_at: number;
  revoked_at: number | null;
  trust_level: Rung;
  trust_window_seconds: number;
  trust_revision: number;
}

function toBridgeAgent(row: RawAgentRow | null): BridgeAgentRecord | undefined {
  if (!row) return undefined;
  return {
    id: row.id,
    alias: row.alias,
    name: row.name,
    scope: row.scope,
    targetAgentId: row.target_agent_id,
    enrollment: row.enrollment,
    state: row.state,
    expiresAt: row.expires_at,
    trustLevel: row.trust_level,
    trustWindowSeconds: row.trust_window_seconds,
  };
}

function normalizeWindowSeconds(raw: number | undefined | null): number {
  if (typeof raw === "number" && TRUST_WINDOWS.includes(raw)) return raw;
  return 43200;
}

export class TrustGate extends DurableObject<TrustGateEnv> {
  private readonly store: SqlTrustStore;
  private readonly engine: TrustEngine;
  private readonly testWaitSeconds: number | null;

  constructor(ctx: DurableObjectState, env: TrustGateEnv) {
    super(ctx, env);

    const parsedTestWait = this.env.TRUST_TEST_WAIT_SECONDS
      ? parseInt(this.env.TRUST_TEST_WAIT_SECONDS, 10)
      : NaN;
    this.testWaitSeconds =
      Number.isFinite(parsedTestWait) && parsedTestWait > 0 ? parsedTestWait : null;

    const effectiveWaitMs = (windowSeconds: number) =>
      (this.testWaitSeconds ?? normalizeWindowSeconds(windowSeconds)) * 1000;

    const readAgentById = async (id: string): Promise<RawAgentRow | null> =>
      (await this.env.DB.prepare(
        `SELECT id, alias, name, scope, target_agent_id, enrollment, state, expires_at,
                created_at, revoked_at, trust_level, trust_window_seconds, trust_revision
         FROM agents WHERE id = ?1`
      )
        .bind(id)
        .first<RawAgentRow>()) ?? null;

    const toLiveGrant = (row: RawAgentRow | null): Grant | undefined => {
      if (!row) return undefined;
      return {
        grantId: row.id,
        token: "",
        tenant: "bridge",
        actor: row.id,
        defaultRung: row.trust_level,
        waitWindowMs: effectiveWaitMs(row.trust_window_seconds),
        ceilingRung: "autonomous",
        createdAt: row.created_at * 1000,
        expiresAt: row.expires_at != null ? row.expires_at * 1000 : undefined,
        revokedAt: row.state === "revoked" ? (row.revoked_at ?? 1) * 1000 : undefined,
      };
    };

    const backend: BridgeBackend = {
      async getAgentById(id) {
        return toBridgeAgent(await readAgentById(id));
      },
      resolveRecipient: async (ref) => {
        const row = (await resolveRecipientByRef(this.env.DB, ref)) as RawAgentRow | null;
        return toBridgeAgent(row);
      },
      enqueueTask: async ({
        sender,
        recipient,
        kind,
        payload,
        key,
        threadId,
        notBefore,
        maxAttempts,
        trustActionId,
        trustApprovedBy,
      }) => {
        const res = await postTaskAtomic(
          this.env.DB,
          {
            id: sender.id,
            scope: sender.scope,
            target_agent_id: sender.targetAgentId ?? null,
            enrollment: sender.enrollment,
          },
          {
            toId: recipient.id,
            kind,
            payload,
            key: key ?? null,
            threadId: threadId ?? null,
            notBefore: notBefore ?? null,
            maxAttempts: maxAttempts ?? 3,
            trustActionId,
            trustApprovedBy: trustApprovedBy ?? null,
            includeBodies: true,
          }
        );
        if (!res.ok) {
          const code = res.code || "enqueue_failed";
          if (
            code === "queue_or_sender_limit" ||
            code === "recipient_unavailable" ||
            code === "unauthorized"
          ) {
            throw new PreconditionRefusedError(code);
          }
          throw new Error(code);
        }
        const t = res.task;
        if (!res.duplicate) {
          this.ctx.waitUntil(
            maybeSendTaskNudge(this.env, this.env.DB, {
              taskId: t.id,
              recipientId: recipient.id,
              senderName: t.sender,
              kind: t.kind,
              notBefore: notBefore ?? null,
            })
          );
        }
        return {
          id: t.id,
          senderId: sender.id,
          senderName: t.sender,
          recipientId: recipient.id,
          recipientName: t.recipient,
          kind: t.kind,
          payload: t.payload ?? {},
          key: t.key,
          threadId: t.thread_id,
          notBefore: notBefore ?? null,
          maxAttempts: t.max_attempts,
          status: t.status,
          trustActionId,
          trustApprovedBy: trustApprovedBy ?? null,
        } satisfies BridgeTaskRecord;
      },
      getTaskById: async (id) => {
        const row = await this.env.DB.prepare(
          `SELECT id, sender_id, sender_name, recipient_id, recipient_name,
                  kind, payload, key, thread_id, not_before, max_attempts, status,
                  trust_action_id, trust_approved_by
           FROM tasks WHERE id = ?1`
        )
          .bind(id)
          .first<{
            id: string;
            sender_id: string;
            sender_name: string;
            recipient_id: string;
            recipient_name: string;
            kind: string;
            payload: string;
            key: string | null;
            thread_id: string | null;
            not_before: number | null;
            max_attempts: number;
            status: BridgeTaskRecord["status"];
            trust_action_id: string | null;
            trust_approved_by: BridgeTaskRecord["trustApprovedBy"];
          }>();
        if (!row) return undefined;
        return {
          id: row.id,
          senderId: row.sender_id,
          senderName: row.sender_name,
          recipientId: row.recipient_id,
          recipientName: row.recipient_name,
          kind: row.kind,
          payload: JSON.parse(row.payload),
          key: row.key,
          threadId: row.thread_id,
          notBefore: row.not_before,
          maxAttempts: row.max_attempts,
          status: row.status,
          trustActionId: row.trust_action_id,
          trustApprovedBy: row.trust_approved_by ?? null,
        };
      },
    };

    const promoteAfter = Math.max(1, parseInt(this.env.TRUST_PROMOTE_AFTER || "3", 10) || 3);
    const acceptMostPromoteAfter = Math.max(
      1,
      parseInt(this.env.TRUST_ACCEPT_MOST_PROMOTE_AFTER || "10", 10) || 10
    );
    const rawSpan = this.env.TRUST_ACCEPT_MOST_MIN_SPAN_SECONDS;
    const acceptMostMinSpanSec =
      rawSpan !== undefined && rawSpan !== "" && !Number.isNaN(parseInt(rawSpan, 10))
        ? Math.max(0, parseInt(rawSpan, 10))
        : 24 * 3600;
    const familiarityThreshold = Math.max(
      1,
      parseInt(this.env.TRUST_FAMILIARITY_EXAMPLES || "3", 10) || 3
    );

    this.store = new SqlTrustStore(this.ctx.storage.sql, {
      grantResolver: {
        async getGrant(id) {
          return toLiveGrant(await readAgentById(id));
        },
      },
    });

    this.engine = new TrustEngine({
      store: this.store,
      rules: bridgeRules({
        promoteAfter,
        acceptMostPromoteAfter,
        acceptMostMinSpanMs: acceptMostMinSpanSec * 1000,
        familiarityThreshold,
        waitWindowMs: effectiveWaitMs(43200),
        expiresAfterMs: 72 * 60 * 60 * 1000,
        verifyRequired: true,
      }),
      adapters: [createBridgeAdapter(backend, { deferredVerification: true })],
    });
  }

  private async readAgent(agentId: string): Promise<RawAgentRow | null> {
    return (
      (await this.env.DB.prepare(
        `SELECT id, alias, name, scope, target_agent_id, enrollment, state, expires_at,
                created_at, revoked_at, trust_level, trust_window_seconds, trust_revision
         FROM agents WHERE id = ?1`
      )
        .bind(agentId)
        .first<RawAgentRow>()) ?? null
    );
  }

  private effectiveWaitMs(windowSeconds: number): number {
    return (this.testWaitSeconds ?? normalizeWindowSeconds(windowSeconds)) * 1000;
  }

  private async syncAlarm(): Promise<void> {
    const next = await this.engine.nextWakeAt();
    if (next !== null) {
      await this.ctx.storage.setAlarm(next);
    } else {
      await this.ctx.storage.deleteAlarm();
    }
  }

  async alarm(): Promise<void> {
    await this.runTick();
  }

  async runTick(): Promise<{ expired: string[]; dispatched: string[]; converted: string[] }> {
    const res = await this.engine.tick();
    const sysActor = { type: "system", label: "trust_gate" };
    for (const actionId of res.dispatched) {
      const a = await this.engine.getAction(actionId);
      const taskId = (a?.result as { task?: { id?: string } } | undefined)?.task?.id ?? null;
      await recordAuditEvent(
        this.env.DB,
        sysActor,
        "task.auto_released",
        { type: "task", id: taskId || actionId },
        {
          action_id: actionId,
          sender: a?.spec.facts?.senderName ?? null,
          recipient: a?.spec.facts?.recipientName ?? null,
          kind: a?.spec.facts?.kind ?? null,
        }
      );
    }
    for (const actionId of res.expired) {
      const a = await this.engine.getAction(actionId);
      await recordAuditEvent(
        this.env.DB,
        sysActor,
        "task.review_expired",
        { type: "task", id: actionId },
        {
          sender: a?.spec.facts?.senderName ?? null,
          recipient: a?.spec.facts?.recipientName ?? null,
          kind: a?.spec.facts?.kind ?? null,
        }
      );
    }
    await this.syncAlarm();
    return res;
  }

  // --- Agent-facing RPCs (invoked only by API Worker after token authentication) ---

  async proposeTask(
    senderId: string,
    args: {
      to: string;
      kind: string;
      payload: Record<string, unknown>;
      key: string | null;
      thread_id: string | null;
      not_before: number | null;
      max_attempts: number;
    }
  ) {
    const existingByKey = args.key
      ? await this.store.findActionByProposalKey("bridge", senderId, `${senderId}:${args.key}`)
      : undefined;

    if (!existingByKey) {
      const heldForSender = await this.store.listActions({ grantId: senderId, status: "held" });
      if (heldForSender.length >= LIMITS.MAX_REVIEW_PER_SENDER) {
        return { ok: false, code: "review_queue_limit", status: 429 };
      }
    }

    const res = await this.engine.propose(
      { tenant: "bridge", actor: senderId, grantId: senderId },
      "bridge.post_task",
      args
    );
    await this.syncAlarm();

    if (res.outcome === "denied") {
      const reason = res.reason || res.action.error || "operation_not_permitted";
      const code =
        reason === "unauthorized" || reason === "grant_revoked" || reason === "grant_expired"
          ? "unauthorized"
          : reason === "queue_or_sender_limit"
          ? "queue_or_sender_limit"
          : reason === "recipient_unavailable" || reason.includes("bridge.forbid-unreachable")
          ? "recipient_unavailable"
          : "operation_not_permitted";
      const status =
        code === "unauthorized"
          ? 401
          : code === "queue_or_sender_limit"
          ? 429
          : code === "recipient_unavailable"
          ? 400
          : 403;
      return { ok: false, code, status, action: res.action };
    }

    if (res.outcome === "failed") {
      const err = res.reason || res.action.error || "internal_error";
      const code =
        err === "queue_or_sender_limit" || err === "recipient_unavailable" || err === "unauthorized"
          ? err
          : "internal_error";
      const status = code === "queue_or_sender_limit" ? 429 : code === "unauthorized" ? 401 : 400;
      return { ok: false, code, status, action: res.action };
    }

    return {
      ok: true,
      duplicate: Boolean(res.duplicate),
      outcome: res.outcome,
      action: res.action,
    };
  }

  async getActionForSender(senderId: string, actionId: string): Promise<Action | null> {
    const a = await this.engine.getAction(actionId);
    if (!a || a.spec.caller.actor !== senderId) return null;
    return a;
  }

  async listActionsForSender(senderId: string, limit = 20): Promise<Action[]> {
    const all = await this.engine.listActions({ tenant: "bridge", grantId: senderId });
    return all
      .filter((a) => a.spec.caller.actor === senderId && a.status !== "completed" && a.status !== "denied")
      .slice(0, Math.max(1, Math.min(limit, 100)));
  }

  async cancelActionForSender(senderId: string, actionId: string) {
    const existing = await this.engine.getAction(actionId);
    if (!existing || existing.spec.caller.actor !== senderId) {
      return { ok: false, code: "task_not_found" };
    }
    if (existing.status === "cancelled") {
      return { ok: true, already_cancelled: true, action: existing };
    }
    if (existing.status !== "held") {
      return { ok: false, code: "task_not_cancellable", action: existing };
    }
    const res = await this.engine.cancel(actionId, senderId, "cancelled_by_sender");
    await this.syncAlarm();
    return { ok: true, already_cancelled: res.alreadyCancelled, action: res.action };
  }

  async reportTaskOutcome(
    actionId: string,
    recipientId: string,
    status: "ok" | "failed",
    detail?: string
  ): Promise<{ reported: boolean; envelope?: TrustEnvelope | null }> {
    const existing = await this.engine.getAction(actionId);
    if (!existing) return { reported: false };
    const beforeEnv = await this.engine.getEnvelope(existing.envelopeId);
    await this.engine.report(actionId, {
      attester: "verifier",
      actor: recipientId,
      status,
      detail,
    });
    const afterEnv = await this.engine.getEnvelope(existing.envelopeId);
    if (afterEnv && beforeEnv && beforeEnv.currentRung !== afterEnv.currentRung) {
      await syncAgentTrustInDb(this.env.DB, afterEnv.actor, {
        trustLevel: afterEnv.currentRung,
        trustRevision: afterEnv.revision,
      });
      await recordAuditEvent(
        this.env.DB,
        { type: "system", label: "trust_gate" },
        "trust.demoted",
        { type: "agent", id: afterEnv.actor },
        {
          envelope_id: afterEnv.id,
          from_level: beforeEnv.currentRung,
          to_level: afterEnv.currentRung,
          reason: detail ?? `recipient_${status}`,
        }
      );
    }
    await this.syncAlarm();
    return { reported: true, envelope: afterEnv ?? null };
  }

  // --- Admin-facing RPCs (invoked ONLY by Access-protected Admin Worker) ---

  async getReviewSummary(): Promise<{
    held: number;
    needs_approval: number;
    queued: number;
    promotions_ready: number;
    suggestions_by_agent: Record<string, { nextRung: Rung; reasons: string[] }>;
  }> {
    const held = await this.engine.listActions({ tenant: "bridge", status: "held" });
    const queued = held.filter((a) => a.supervisionRung === "wait_then_act").length;
    const needsApproval = held.length - queued;
    const envelopes = await this.engine.listEnvelopes("bridge");
    const suggestionsByAgent: Record<string, { nextRung: Rung; reasons: string[] }> = {};
    for (const e of envelopes) {
      if (e.state === "active" && e.promotionCandidate) {
        suggestionsByAgent[e.actor] = {
          nextRung: e.promotionCandidate.nextRung,
          reasons: e.promotionCandidate.reasons,
        };
      }
    }
    const promotionsReady = Object.keys(suggestionsByAgent).length;
    return {
      held: held.length,
      needs_approval: needsApproval,
      queued,
      promotions_ready: promotionsReady,
      suggestions_by_agent: suggestionsByAgent,
    };
  }

  async getActionFlags(actionIds: string[]): Promise<
    Record<
      string,
      {
        approval_source: string | null;
        released_by: string | null;
        can_say_should_have_asked: boolean;
        should_have_asked: Action["shouldHaveAsked"];
        decision_basis: Action["decisionBasis"];
      }
    >
  > {
    const out: Record<
      string,
      {
        approval_source: string | null;
        released_by: string | null;
        can_say_should_have_asked: boolean;
        should_have_asked: Action["shouldHaveAsked"];
        decision_basis: Action["decisionBasis"];
      }
    > = {};
    for (const id of actionIds.slice(0, 100)) {
      const a = await this.engine.getAction(id);
      if (!a) continue;
      const isAuto =
        Boolean(a.approvalSource) &&
        AUTOMATIC_APPROVAL_SOURCES.includes(a.approvalSource as Rung);
      out[id] = {
        approval_source: a.approvalSource ?? null,
        released_by: a.releasedBy ?? null,
        can_say_should_have_asked:
          a.status === "completed" && isAuto && !a.shouldHaveAsked,
        should_have_asked: a.shouldHaveAsked ?? null,
        decision_basis: a.decisionBasis ?? null,
      };
    }
    return out;
  }

  async listReviewState(): Promise<{
    held_actions: Action[];
    recent_actions: Action[];
    envelopes: Array<TrustEnvelope & { learned_patterns: LearnedPatternSummary[] }>;
  }> {
    await this.runTick();
    const allActions = await this.engine.listActions({ tenant: "bridge" });
    const held = allActions.filter((a) => a.status === "held");
    const recent = allActions.filter((a) => a.status !== "held").slice(0, 40);
    const envelopes = await this.engine.listEnvelopes("bridge");
    const enrichedEnvelopes = await Promise.all(
      envelopes.map(async (env) => ({
        ...env,
        learned_patterns: await this.engine.getLearnedPatterns(env.id),
      }))
    );
    return { held_actions: held, recent_actions: recent, envelopes: enrichedEnvelopes };
  }

  async getAgentTrustView(agentId: string) {
    const agent = await this.readAgent(agentId);
    if (!agent) return null;
    const windowSec = normalizeWindowSeconds(agent.trust_window_seconds);
    const envelope = await this.engine.ensureEnvelope(
      { tenant: "bridge", actor: agent.id, grantId: agent.id },
      "bridge.send",
      null,
      { rung: agent.trust_level, waitWindowMs: this.effectiveWaitMs(windowSec) }
    );
    const patterns = await this.engine.getLearnedPatterns(envelope.id);
    return {
      agent_id: agent.id,
      agent_name: agent.alias || agent.name,
      mode: envelope.currentRung,
      window_seconds: windowSec,
      revision: envelope.revision,
      state: envelope.state,
      suggestion: envelope.promotionCandidate
        ? {
            mode: envelope.promotionCandidate.nextRung,
            reasons: envelope.promotionCandidate.reasons,
            qualifying_count: envelope.promotionCandidate.qualifyingCount,
          }
        : null,
      learned_patterns: patterns,
      history: [...envelope.events].reverse(),
      envelope_id: envelope.id,
    };
  }

  async getActionExplanation(actionId: string) {
    const action = await this.engine.getAction(actionId);
    if (!action) return null;
    const envelope = await this.engine.getEnvelope(action.envelopeId);
    const agent = await this.readAgent(action.spec.caller.actor);
    const isAuto =
      Boolean(action.approvalSource) &&
      AUTOMATIC_APPROVAL_SOURCES.includes(action.approvalSource as Rung);
    return {
      action,
      agent_id: action.spec.caller.actor,
      agent_name: (agent ? agent.alias || agent.name : null) ?? String(action.spec.facts?.senderName ?? action.spec.caller.actor),
      approved_by_level: isAuto ? action.approvalSource : null,
      can_say_should_have_asked:
        action.status === "completed" && isAuto && !action.shouldHaveAsked,
      should_have_asked: action.shouldHaveAsked ?? null,
      trust: envelope
        ? {
            mode: envelope.currentRung,
            window_seconds: normalizeWindowSeconds(agent?.trust_window_seconds),
            revision: envelope.revision,
          }
        : null,
    };
  }

  async setAgentTrustLevel(
    agentId: string,
    input: {
      trustLevel: Rung;
      trustWindowSeconds?: number;
      expectedRevision?: number;
      source?: string;
      reason?: string;
      relatedActionId?: string;
    },
    adminEmail: string
  ) {
    const agent = await this.readAgent(agentId);
    if (!agent || agent.state !== "active") {
      throw new Error("agent_not_found");
    }
    const prevWindowSec = normalizeWindowSeconds(agent.trust_window_seconds);
    const nextWindowSec =
      input.trustWindowSeconds !== undefined
        ? normalizeWindowSeconds(input.trustWindowSeconds)
        : prevWindowSec;

    const existing = await this.engine.ensureEnvelope(
      { tenant: "bridge", actor: agent.id, grantId: agent.id },
      "bridge.send",
      null,
      { rung: agent.trust_level, waitWindowMs: this.effectiveWaitMs(prevWindowSec) }
    );

    const prevMode = existing.currentRung;
    const updated = await this.engine.setTrustLevel(existing.id, {
      rung: input.trustLevel,
      waitWindowMs: this.effectiveWaitMs(nextWindowSec),
      expectedRevision: input.expectedRevision,
      actor: adminEmail,
      source: input.source ?? "settings_review",
      reason: input.reason,
      relatedActionId: input.relatedActionId,
    });

    // If only window_seconds changed in test override mode, engine.waitWindowMs might be unchanged;
    // always persist D1 trust_window_seconds and keep revision monotonic.
    const nextRevision =
      nextWindowSec !== prevWindowSec && updated.revision === existing.revision
        ? updated.revision + 1
        : updated.revision;

    await syncAgentTrustInDb(this.env.DB, agent.id, {
      trustLevel: updated.currentRung,
      trustWindowSeconds: nextWindowSec,
      trustRevision: nextRevision,
    });

    if (prevMode !== updated.currentRung || prevWindowSec !== nextWindowSec) {
      await recordAuditEvent(
        this.env.DB,
        { type: "admin", label: adminEmail },
        "trust.level_changed",
        { type: "agent", id: agent.id, label: agent.name },
        {
          from_level: prevMode,
          to_level: updated.currentRung,
          from_window_seconds: prevWindowSec,
          to_window_seconds: nextWindowSec,
          source: input.source ?? "settings_review",
          reason: input.reason ? input.reason.slice(0, 200) : null,
        }
      );
    }

    await this.syncAlarm();
    return this.getAgentTrustView(agent.id);
  }

  async approveAction(actionId: string, adminEmail: string, expectedDigest?: string) {
    const res = await this.engine.approve(actionId, adminEmail, { expectedDigest });
    await this.syncAlarm();
    const taskId = (res.action.result as { task?: { id?: string } } | undefined)?.task?.id ?? null;
    if (!res.alreadyProcessed) {
      await recordAuditEvent(
        this.env.DB,
        { type: "admin", label: adminEmail },
        "task.approved",
        { type: "task", id: taskId || res.action.id },
        {
          action_id: res.action.id,
          sender: res.action.spec.facts?.senderName ?? null,
          recipient: res.action.spec.facts?.recipientName ?? null,
          kind: res.action.spec.facts?.kind ?? null,
          status: res.action.status,
        }
      );
    }
    return res;
  }

  async releaseAction(actionId: string, adminEmail: string, expectedDigest?: string) {
    const res = await this.engine.releaseNow(actionId, adminEmail, { expectedDigest });
    await this.syncAlarm();
    const taskId = (res.action.result as { task?: { id?: string } } | undefined)?.task?.id ?? null;
    if (!res.alreadyProcessed) {
      await recordAuditEvent(
        this.env.DB,
        { type: "admin", label: adminEmail },
        "task.released_now",
        { type: "task", id: taskId || res.action.id },
        {
          action_id: res.action.id,
          sender: res.action.spec.facts?.senderName ?? null,
          recipient: res.action.spec.facts?.recipientName ?? null,
          kind: res.action.spec.facts?.kind ?? null,
          status: res.action.status,
        }
      );
    }
    return res;
  }

  async rejectAction(actionId: string, adminEmail: string, reason = "rejected") {
    const action = await this.engine.reject(actionId, adminEmail, reason);
    await this.syncAlarm();
    await recordAuditEvent(
      this.env.DB,
      { type: "admin", label: adminEmail },
      "task.rejected",
      { type: "task", id: action.id },
      {
        sender: action.spec.facts?.senderName ?? null,
        recipient: action.spec.facts?.recipientName ?? null,
        kind: action.spec.facts?.kind ?? null,
        reason: reason.slice(0, 200),
      }
    );
    return { action };
  }

  async stopAction(actionId: string, adminEmail: string, reason = "stopped") {
    const action = await this.engine.stop(actionId, adminEmail, reason);
    await this.syncAlarm();
    await recordAuditEvent(
      this.env.DB,
      { type: "admin", label: adminEmail },
      "task.stopped",
      { type: "task", id: action.id },
      {
        sender: action.spec.facts?.senderName ?? null,
        recipient: action.spec.facts?.recipientName ?? null,
        kind: action.spec.facts?.kind ?? null,
        reason: reason.slice(0, 200),
      }
    );
    return { action };
  }

  async shouldHaveAsked(actionId: string, adminEmail: string, reason?: string) {
    const res = await this.engine.shouldHaveAsked(actionId, adminEmail, reason);
    if (!res.alreadyRecorded) {
      await syncAgentTrustInDb(this.env.DB, res.envelope.actor, {
        trustLevel: res.envelope.currentRung,
        trustRevision: res.envelope.revision,
      });
      await recordAuditEvent(
        this.env.DB,
        { type: "admin", label: adminEmail },
        "trust.should_have_asked",
        { type: "task", id: res.action.id },
        {
          agent_id: res.envelope.actor,
          approved_mode: res.action.shouldHaveAsked?.approvedMode ?? null,
          from_level: res.action.shouldHaveAsked?.fromRung ?? null,
          to_level: res.movedTo ?? res.envelope.currentRung,
        }
      );
    }
    await this.syncAlarm();
    const explanation = await this.getActionExplanation(actionId);
    return {
      already_recorded: res.alreadyRecorded,
      moved_to: res.movedTo,
      explanation,
    };
  }

  async confirmStepUp(envelopeId: string, adminEmail: string) {
    const before = await this.engine.getEnvelope(envelopeId);
    const envelope = await this.engine.confirmStepUp(envelopeId, adminEmail);
    await syncAgentTrustInDb(this.env.DB, envelope.actor, {
      trustLevel: envelope.currentRung,
      trustRevision: envelope.revision,
    });
    await this.syncAlarm();
    await recordAuditEvent(
      this.env.DB,
      { type: "admin", label: adminEmail },
      "trust.graduated",
      { type: "agent", id: envelope.actor },
      {
        envelope_id: envelope.id,
        from_level: before?.currentRung ?? null,
        to_level: envelope.currentRung,
      }
    );
    return { envelope };
  }

  async stepDown(envelopeId: string, adminEmail: string, reason = "manual_step_down") {
    const before = await this.engine.getEnvelope(envelopeId);
    const envelope = await this.engine.stepDown(envelopeId, adminEmail, reason);
    await syncAgentTrustInDb(this.env.DB, envelope.actor, {
      trustLevel: envelope.currentRung,
      trustRevision: envelope.revision,
    });
    await this.syncAlarm();
    await recordAuditEvent(
      this.env.DB,
      { type: "admin", label: adminEmail },
      "trust.stepped_down",
      { type: "agent", id: envelope.actor },
      {
        envelope_id: envelope.id,
        from_level: before?.currentRung ?? null,
        to_level: envelope.currentRung,
        reason: reason.slice(0, 200),
      }
    );
    return { envelope };
  }

  async setBlocked(envelopeId: string, blocked: boolean, adminEmail: string, reason?: string) {
    const envelope = blocked
      ? await this.engine.blockEnvelope(envelopeId, adminEmail, reason || "blocked_by_operator")
      : await this.engine.unblockEnvelope(envelopeId, adminEmail, reason || "unblocked_by_operator");
    await syncAgentTrustInDb(this.env.DB, envelope.actor, {
      trustLevel: envelope.currentRung,
      trustRevision: envelope.revision,
    });
    await this.syncAlarm();
    await recordAuditEvent(
      this.env.DB,
      { type: "admin", label: adminEmail },
      blocked ? "trust.blocked" : "trust.unblocked",
      { type: "agent", id: envelope.actor },
      {
        envelope_id: envelope.id,
        state: envelope.state,
      }
    );
    return { envelope };
  }

  async onAgentRevoked(agentId: string, actorLabel: string): Promise<{ cancelled: number; tombstoned_envelopes: number }> {
    const held = await this.engine.listActions({ tenant: "bridge", status: "held" });
    let cancelled = 0;
    for (const a of held) {
      const pre = a.spec.preconditions as { recipientId?: string } | undefined;
      const isSender = a.spec.caller.actor === agentId;
      const isRecipient = pre?.recipientId === agentId;
      if (!isSender && !isRecipient) continue;
      try {
        await this.engine.cancel(a.id, actorLabel, isSender ? "sender_revoked" : "recipient_revoked");
        cancelled++;
      } catch {
        // Already transitioned concurrently.
      }
    }
    // Explicitly tombstone all TrustEnvelopes belonging to the revoked agent UUID.
    // (Recipient familiarity is already UUID-keyed `${recipient.id}:${kind}`, so any
    // replacement agent with a new UUID starts completely unfamiliar.)
    let tombstonedEnvelopes = 0;
    const envs = await this.engine.listEnvelopes("bridge");
    for (const env of envs) {
      if (env.actor !== agentId || env.state === "blocked") continue;
      try {
        await this.engine.blockEnvelope(env.id, actorLabel, "agent_revoked");
        tombstonedEnvelopes++;
      } catch {
        // Already blocked/retired concurrently.
      }
    }
    await this.syncAlarm();
    return { cancelled, tombstoned_envelopes: tombstonedEnvelopes };
  }

  async onAgentPolicyChanged(agentId: string, actorLabel: string): Promise<void> {
    const agent = await this.readAgent(agentId);
    if (agent && agent.state === "active") {
      const windowSec = normalizeWindowSeconds(agent.trust_window_seconds);
      const env = await this.engine.ensureEnvelope(
        { tenant: "bridge", actor: agent.id, grantId: agent.id },
        "bridge.send",
        null,
        { rung: agent.trust_level, waitWindowMs: this.effectiveWaitMs(windowSec) }
      );
      if (env.currentRung !== agent.trust_level || env.waitWindowMs !== this.effectiveWaitMs(windowSec)) {
        const updated = await this.engine.setTrustLevel(env.id, {
          rung: agent.trust_level,
          waitWindowMs: this.effectiveWaitMs(windowSec),
          actor: actorLabel,
          source: "scope_update",
        });
        await syncAgentTrustInDb(this.env.DB, agent.id, {
          trustLevel: updated.currentRung,
          trustWindowSeconds: windowSec,
          trustRevision: updated.revision,
        });
      }
    }

    const held = await this.engine.listActions({ tenant: "bridge", status: "held" });
    const now = Date.now();
    for (const a of held) {
      const pre = a.spec.preconditions as { senderId?: string; recipientId?: string } | undefined;
      if (!pre?.senderId || !pre?.recipientId) continue;
      if (pre.senderId !== agentId && pre.recipientId !== agentId) continue;
      const [sRow, rRow] = await Promise.all([
        this.readAgent(pre.senderId),
        this.readAgent(pre.recipientId),
      ]);
      const s = toBridgeAgent(sRow);
      const r = toBridgeAgent(rRow);
      if (!s || !r || !isBridgeAgentReachable(s, r, now)) {
        try {
          await this.engine.cancel(a.id, actorLabel, "scope_changed_unreachable");
        } catch {
          // Ignore concurrent transition.
        }
      }
    }
    await this.syncAlarm();
  }

  async nudgeTask(
    taskId: string,
    target: "recipient" | "sender" = "recipient"
  ): Promise<{ ok: boolean; status: string; at?: number }> {
    const row = await this.env.DB.prepare(
      `SELECT id, sender_id, recipient_id, sender_name, recipient_name, kind, status
       FROM tasks WHERE id = ?1`
    )
      .bind(taskId)
      .first<{
        id: string;
        sender_id: string;
        recipient_id: string;
        sender_name: string;
        recipient_name: string;
        kind: string;
        status: string;
      }>();
    if (!row) {
      return { ok: false, status: "task_not_found" };
    }
    if (target === "sender") {
      if (row.status !== "done" && row.status !== "failed") {
        return { ok: false, status: "task_not_completed" };
      }
      return maybeSendReplyNudge(this.env, this.env.DB, {
        taskId: row.id,
        senderId: row.sender_id,
        recipientName: row.recipient_name,
        kind: row.kind,
        taskStatus: row.status,
        force: true,
      });
    }
    if (row.status !== "pending") {
      return { ok: false, status: "task_not_pending" };
    }
    return maybeSendTaskNudge(this.env, this.env.DB, {
      taskId: row.id,
      recipientId: row.recipient_id,
      senderName: row.sender_name,
      kind: row.kind,
      notBefore: null,
      force: true,
    });
  }
}
