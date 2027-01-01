import type {
  Action,
  ActionAdapter,
  ApprovalSource,
  CapabilityRule,
  PreparedAction,
  Rung,
  VerifyResult,
} from './core/types.ts'

export type BridgeEnrollment = 'invite' | 'mint'
export type BridgeScope = 'send' | 'receive' | 'exchange'

export interface BridgeAgentRecord {
  id: string
  alias?: string | null
  name: string
  scope: BridgeScope
  targetAgentId?: string | null
  enrollment: BridgeEnrollment
  state: 'pending' | 'active' | 'revoked'
  expiresAt?: number | null
  trustLevel?: Rung
  trustWindowSeconds?: number
}

export function bridgeAgentLabel(a: Pick<BridgeAgentRecord, 'id' | 'alias' | 'name'>): string {
  if (a.alias) return a.alias
  const id8 = typeof a.id === 'string' && a.id.length >= 8 ? a.id.slice(0, 8) : ''
  return id8 ? `${a.name} (${id8})` : a.name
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
  trustApprovedBy?: ApprovalSource | null
}

export interface BridgeBackend {
  getAgentById(id: string): Promise<BridgeAgentRecord | undefined> | BridgeAgentRecord | undefined
  resolveRecipient(ref: string): Promise<BridgeAgentRecord | undefined> | BridgeAgentRecord | undefined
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
    trustApprovedBy?: ApprovalSource | null
  }): Promise<BridgeTaskRecord> | BridgeTaskRecord
  getTaskById?(id: string): Promise<BridgeTaskRecord | undefined> | BridgeTaskRecord | undefined
}

// Universal 1-to-1 peer reachability: all active agents are equal peers.
// Scope governs direction; Progressive Trust governs supervision per agent,
// with Accept most learning familiarity per exact (recipient, kind) pair.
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
  return sender.scope === 'exchange'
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

  resolveRecipient(ref: string): BridgeAgentRecord | undefined {
    const clean = ref.trim().toLowerCase()
    const byId = this.agentsById.get(clean)
    if (byId) return { ...byId }
    for (const a of this.agentsById.values()) {
      if (a.state !== 'revoked' && a.alias && a.alias.toLowerCase() === clean) return { ...a }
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
    trustApprovedBy?: ApprovalSource | null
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
      trustApprovedBy: input.trustApprovedBy ?? null,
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
    description: 'Post a 1-to-1 task message from one agent to a reachable peer on Agent Task Bridge.',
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

      const senderLabel = bridgeAgentLabel(sender)
      const recipient = await backend.resolveRecipient(to)
      if (!recipient) {
        return {
          facts: { senderId: sender.id, to, kind },
          summary: `${senderLabel} -> ${to} (${kind})`,
          payload: args,
          invalidReason: 'recipient_unavailable',
        }
      }

      const recipientLabel = bridgeAgentLabel(recipient)
      const reachable = isBridgeAgentReachable(sender, recipient, ctx.now)
      const payloadJson = JSON.stringify(payload)
      // Key learned familiarity strictly by immutable recipient UUID so rebinding an alias
      // to a new agent principal NEVER inherits prior accept_most familiarity.
      const patternKey = `${recipient.id}:${kind}`

      return {
        facts: {
          senderId: sender.id,
          senderName: senderLabel,
          senderScope: sender.scope,
          senderTrustLevel: sender.trustLevel ?? 'always_ask',
          recipientId: recipient.id,
          recipientName: recipientLabel,
          reachable,
          kind,
          payloadBytes: payloadJson.length,
        },
        summary: `${senderLabel} -> ${recipientLabel} [${kind}]`,
        payload: {
          to: recipient.id,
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
          recipientName: recipientLabel,
        },
        patternKey,
        patternFields: { recipient: recipientLabel, recipientId: recipient.id, kind },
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
        trustApprovedBy: action.approvalSource ?? null,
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
  acceptMostPromoteAfter?: number
  acceptMostMinSpanMs?: number
  familiarityThreshold?: number
  waitWindowMs?: number
  expiresAfterMs?: number
  verifyRequired?: boolean
}): CapabilityRule[] {
  const promoteAfter = options?.promoteAfter ?? 3
  const acceptMostPromoteAfter = options?.acceptMostPromoteAfter ?? 10
  const acceptMostMinSpanMs = options?.acceptMostMinSpanMs ?? 24 * 60 * 60_000
  const familiarityThreshold = options?.familiarityThreshold ?? 3
  const waitWindowMs = options?.waitWindowMs ?? 300_000
  const expiresAfterMs = options?.expiresAfterMs ?? 72 * 60 * 60_000
  const verifyRequired = options?.verifyRequired ?? true

  return [
    {
      id: 'bridge.forbid-unreachable',
      tool: 'bridge.post_task',
      description: 'Block tasks to unreachable recipients under scope rules',
      effect: 'forbid',
      match: (facts) => facts.reachable !== true,
    },
    {
      id: 'bridge.send',
      tool: 'bridge.post_task',
      description: '1-to-1 messaging with 4-step progressive trust and per-(recipient, kind) learned familiarity',
      effect: 'permit',
      match: () => true,
      startRung: 'always_ask',
      ceilingRung: 'autonomous',
      ladder: ['always_ask', 'wait_then_act', 'accept_most', 'autonomous'],
      promoteAfter,
      acceptMostPromoteAfter,
      acceptMostMinSpanMs,
      familiarityThreshold,
      waitWindowMs,
      expiresAfterMs,
      verifyRequired,
    },
  ]
}
