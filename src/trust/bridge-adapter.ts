import type {
  Action,
  ActionAdapter,
  CapabilityRule,
  PreparedAction,
  Rung,
  VerifyResult,
} from './core/types.ts'

export type BridgeEnrollment = 'invite' | 'mint' | 'register'
export type BridgeScope = 'send' | 'receive' | 'exchange'
export type BridgeTargetZone = 'local_swarm' | 'external'

export interface BridgeAgentRecord {
  id: string
  name: string
  scope: BridgeScope
  targetAgentId?: string | null
  enrollment: BridgeEnrollment
  state: 'pending' | 'active' | 'revoked'
  expiresAt?: number | null
  trustMode?: Rung
  ceilingRung?: Rung | 'forbid'
  allowLocalIngress?: boolean
}

export interface BridgeTaskRecord {
  id: string
  senderId: string
  senderName: string
  recipientId: string
  recipientName: string
  kind: string
  payload: Record<string, unknown>
  key?: string | null
  threadId?: string | null
  notBefore?: number | null
  maxAttempts?: number
  status: 'pending' | 'claimed' | 'done' | 'failed' | 'cancelled'
  result?: unknown
  trustActionId?: string | null
}

export interface BridgeBackend {
  getAgentById(id: string): Promise<BridgeAgentRecord | undefined> | BridgeAgentRecord | undefined
  getAgentByName(name: string): Promise<BridgeAgentRecord | undefined> | BridgeAgentRecord | undefined
  enqueueTask(input: {
    sender: BridgeAgentRecord
    recipient: BridgeAgentRecord
    kind: string
    payload: Record<string, unknown>
    key?: string | null
    threadId?: string | null
    notBefore?: number | null
    maxAttempts?: number
    trustActionId: string
  }): Promise<BridgeTaskRecord> | BridgeTaskRecord
  getTaskById?(id: string): Promise<BridgeTaskRecord | undefined> | BridgeTaskRecord | undefined
}

export function isBridgeAgentReachable(
  sender: BridgeAgentRecord,
  recipient: BridgeAgentRecord,
  nowMs: number,
): boolean {
  const nowSec = Math.floor(nowMs / 1000)
  if (sender.state !== 'active' || (sender.expiresAt != null && sender.expiresAt <= nowSec)) return false
  if (recipient.state !== 'active' || (recipient.expiresAt != null && recipient.expiresAt <= nowSec)) return false
  if (sender.scope === 'receive' || recipient.scope === 'send') return false
  if (sender.id === recipient.id) return false
  if (sender.scope === 'send') return recipient.id === sender.targetAgentId
  if (sender.scope === 'exchange') {
    if (sender.enrollment === 'register') return true
    if (recipient.enrollment !== 'register') return true
    return Boolean(sender.allowLocalIngress)
  }
  return false
}

export class InMemoryBridgeBackend implements BridgeBackend {
  readonly agentsById = new Map<string, BridgeAgentRecord>()
  readonly tasks = new Map<string, BridgeTaskRecord>()
  private readonly byActionId = new Map<string, BridgeTaskRecord>()
  executeCount = 0
  tamperVerify = false

  constructor(agents: BridgeAgentRecord[] = []) {
    for (const a of agents) this.agentsById.set(a.id, { ...a })
  }

  getAgentById(id: string): BridgeAgentRecord | undefined {
    const a = this.agentsById.get(id)
    return a ? { ...a } : undefined
  }

  getAgentByName(name: string): BridgeAgentRecord | undefined {
    const lower = name.toLowerCase()
    for (const a of this.agentsById.values()) {
      if (a.name.toLowerCase() === lower) return { ...a }
    }
    return undefined
  }

  enqueueTask(input: {
    sender: BridgeAgentRecord
    recipient: BridgeAgentRecord
    kind: string
    payload: Record<string, unknown>
    key?: string | null
    threadId?: string | null
    notBefore?: number | null
    maxAttempts?: number
    trustActionId: string
  }): BridgeTaskRecord {
    const existing = this.byActionId.get(input.trustActionId)
    if (existing) return { ...existing }
    this.executeCount += 1
    const task: BridgeTaskRecord = {
      id: `tsk_${this.tasks.size + 1}`,
      senderId: input.sender.id,
      senderName: input.sender.name,
      recipientId: input.recipient.id,
      recipientName: input.recipient.name,
      kind: input.kind,
      payload: structuredClone(input.payload),
      key: input.key ?? null,
      threadId: input.threadId ?? null,
      notBefore: input.notBefore ?? null,
      maxAttempts: input.maxAttempts ?? 3,
      status: 'pending',
      trustActionId: input.trustActionId,
    }
    this.tasks.set(task.id, task)
    this.byActionId.set(input.trustActionId, task)
    return { ...task }
  }

  getTaskById(id: string): BridgeTaskRecord | undefined {
    const t = this.tasks.get(id)
    return t ? { ...t } : undefined
  }
}

export function createBridgeAdapter(
  backend: BridgeBackend,
  options?: { deferredVerification?: boolean },
): ActionAdapter {
  const deferredVerification = options?.deferredVerification ?? true
  return {
    tool: 'bridge.post_task',
    description: 'Post a task message from one agent to a reachable recipient on Agent Task Bridge.',
    inputSchema: {
      type: 'object',
      required: ['to', 'kind'],
      properties: {
        to: { type: 'string' },
        kind: { type: 'string' },
        payload: { type: 'object' },
        key: { type: ['string', 'null'] },
        thread_id: { type: ['string', 'null'] },
        not_before: { type: ['number', 'null'] },
        max_attempts: { type: 'integer' },
      },
    },
    guarantees: {
      immutablePayload: true,
      preconditions: true,
      idempotent: true,
      independentReadback: true,
      reversible: false,
    },
    async prepare(args, ctx): Promise<PreparedAction> {
      const to = typeof args.to === 'string' ? args.to.trim() : ''
      const kind = typeof args.kind === 'string' ? args.kind.trim() : ''
      const payload =
        args.payload && typeof args.payload === 'object' && !Array.isArray(args.payload)
          ? (args.payload as Record<string, unknown>)
          : {}
      const key = typeof args.key === 'string' && args.key.trim() ? args.key.trim() : null
      const threadId = typeof args.thread_id === 'string' && args.thread_id.trim() ? args.thread_id.trim() : null
      const notBefore = typeof args.not_before === 'number' ? args.not_before : null
      const maxAttempts = typeof args.max_attempts === 'number' ? args.max_attempts : 3

      if (!to || !kind) {
        return {
          facts: {},
          summary: 'Invalid bridge task',
          payload: args,
          invalidReason: 'invalid_arguments',
        }
      }

      const sender = await backend.getAgentById(ctx.caller.actor)
      if (!sender || sender.state !== 'active') {
        return {
          facts: {},
          summary: `Unauthorized sender ${ctx.caller.actor}`,
          payload: args,
          invalidReason: 'unauthorized',
        }
      }

      const recipient = await backend.getAgentByName(to)
      if (!recipient) {
        return {
          facts: { senderId: sender.id, to, kind },
          summary: `${sender.name} -> ${to} (${kind})`,
          payload: args,
          invalidReason: 'recipient_unavailable',
        }
      }

      const targetZone: BridgeTargetZone = recipient.enrollment === 'register' ? 'local_swarm' : 'external'
      const reachable = isBridgeAgentReachable(sender, recipient, ctx.now)
      const payloadJson = JSON.stringify(payload)

      return {
        facts: {
          senderId: sender.id,
          senderName: sender.name,
          senderEnrollment: sender.enrollment,
          senderScope: sender.scope,
          senderTrustMode: sender.trustMode ?? (sender.enrollment === 'register' ? 'auto' : 'ask_first'),
          senderCeilingRung: sender.ceilingRung ?? (sender.enrollment === 'register' ? 'auto' : 'ask_first'),
          allowLocalIngress: Boolean(sender.allowLocalIngress),
          recipientId: recipient.id,
          recipientName: recipient.name,
          recipientEnrollment: recipient.enrollment,
          targetZone,
          reachable,
          kind,
          payloadBytes: payloadJson.length,
        },
        summary: `${sender.name} -> ${recipient.name} [${kind}]${targetZone === 'local_swarm' ? ' (local swarm)' : ''}`,
        payload: {
          to: recipient.name,
          recipientId: recipient.id,
          kind,
          payload,
          key,
          thread_id: threadId,
          not_before: notBefore,
          max_attempts: maxAttempts,
        },
        preconditions: {
          senderId: sender.id,
          recipientId: recipient.id,
          recipientName: recipient.name,
        },
        proposalKey: key ? `${sender.id}:${key}` : undefined,
        idempotencyKey: key ? `bridge:${sender.id}:${key}` : undefined,
        dedupKey: key ? `bridge:${sender.id}:${key}` : undefined,
      }
    },
    async checkPreconditions(action: Action, ctx?: { now: number }) {
      const pre = action.spec.preconditions as { senderId?: string; recipientId?: string } | undefined
      if (!pre?.senderId || !pre?.recipientId) return { ok: false, reason: 'missing_preconditions' }
      const sender = await backend.getAgentById(pre.senderId)
      const recipient = await backend.getAgentById(pre.recipientId)
      if (!sender || !recipient) return { ok: false, reason: 'recipient_unavailable' }
      if (!isBridgeAgentReachable(sender, recipient, ctx?.now ?? Date.now())) {
        return { ok: false, reason: 'recipient_unavailable' }
      }
      return { ok: true }
    },
    async execute(action: Action) {
      const payload = action.spec.payload as {
        recipientId: string
        kind: string
        payload: Record<string, unknown>
        key?: string | null
        thread_id?: string | null
        not_before?: number | null
        max_attempts?: number
      }
      const sender = await backend.getAgentById(action.spec.caller.actor)
      const recipient = await backend.getAgentById(payload.recipientId)
      if (!sender || !recipient) throw new Error('recipient_unavailable')
      const task = await backend.enqueueTask({
        sender,
        recipient,
        kind: payload.kind,
        payload: payload.payload,
        key: payload.key ?? null,
        threadId: payload.thread_id ?? null,
        notBefore: payload.not_before ?? null,
        maxAttempts: payload.max_attempts ?? 3,
        trustActionId: action.id,
      })
      return { task }
    },
    async verify(action: Action, result: unknown): Promise<VerifyResult> {
      const res = result as { task?: BridgeTaskRecord } | undefined
      if (!res?.task?.id) {
        return { status: 'failed', attester: 'verifier', detail: 'missing enqueued task id' }
      }
      if (backend.getTaskById) {
        const readback = await backend.getTaskById(res.task.id)
        if (!readback || readback.trustActionId !== action.id) {
          return { status: 'failed', attester: 'verifier', detail: 'task readback mismatch' }
        }
      }
      if (deferredVerification) {
        // Recipient completion (complete_task done/failed -> engine.report) provides real verification.
        return {
          status: 'non_informative',
          attester: 'verifier',
          detail: 'queued_awaiting_recipient_completion',
          observed: { taskId: res.task.id },
        }
      }
      if (backend instanceof InMemoryBridgeBackend && backend.tamperVerify) {
        return { status: 'failed', attester: 'verifier', detail: 'tampered readback' }
      }
      return {
        status: 'verified',
        attester: 'verifier',
        detail: `enqueued task ${res.task.id}`,
        observed: { taskId: res.task.id },
      }
    },
  }
}

export function bridgeRules(options?: {
  promoteAfter?: number
  waitWindowMs?: number
  expiresAfterMs?: number
  verifyRequired?: boolean
}): CapabilityRule[] {
  const promoteAfter = options?.promoteAfter ?? 3
  const waitWindowMs = options?.waitWindowMs ?? 15 * 60_000
  const expiresAfterMs = options?.expiresAfterMs ?? 72 * 60 * 60_000
  const verifyRequired = options?.verifyRequired ?? true
  const scopeByZoneAndKind = (facts: Record<string, unknown>) =>
    `${String(facts.targetZone ?? 'external')}:${String(facts.kind ?? 'unknown')}`

  return [
    {
      id: 'bridge.forbid-unreachable',
      tool: 'bridge.post_task',
      description: 'Block tasks to unreachable recipients (including external -> local without allow_local_ingress)',
      effect: 'forbid',
      match: (facts) => facts.reachable !== true,
    },
    {
      id: 'bridge.trusted-direct',
      tool: 'bridge.post_task',
      description: 'Trusted agents configured for direct auto delivery',
      effect: 'permit',
      match: (facts) => facts.senderTrustMode === 'auto' && facts.senderCeilingRung === 'auto',
      scopeKey: scopeByZoneAndKind,
      startRung: 'auto',
      ceilingRung: 'auto',
      verifyRequired: false,
    },
    {
      id: 'bridge.external-to-local',
      tool: 'bridge.post_task',
      description: 'External agent messaging local trusted swarm (scoped per kind, capped by agent grant ceiling)',
      effect: 'permit',
      match: (facts) => facts.senderEnrollment !== 'register' && facts.targetZone === 'local_swarm',
      scopeKey: scopeByZoneAndKind,
      startRung: 'ask_first',
      ceilingRung: 'act_and_report',
      ladder: ['ask_first', 'wait_then_act', 'act_and_report'],
      promoteAfter,
      waitWindowMs,
      expiresAfterMs,
      verifyRequired,
    },
    {
      id: 'bridge.supervised-outbound',
      tool: 'bridge.post_task',
      description: 'Supervised agent outbound tasks (scoped per target zone and kind)',
      effect: 'permit',
      match: () => true,
      scopeKey: scopeByZoneAndKind,
      startRung: 'ask_first',
      ceilingRung: 'act_and_report',
      ladder: ['ask_first', 'wait_then_act', 'act_and_report'],
      promoteAfter,
      waitWindowMs,
      expiresAfterMs,
      verifyRequired,
    },
  ]
}
