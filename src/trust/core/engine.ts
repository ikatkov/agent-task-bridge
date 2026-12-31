import {
  computeEffectiveRung,
  matchRule,
  minRung,
  nextRungOnLadder,
  rungIndex,
  validateGrant,
} from './policy.ts'
import { MemoryStore } from './store.ts'
import {
  TERMINAL_STATUSES,
  type Action,
  type ActionAdapter,
  type ActionEvent,
  type ActionStatus,
  type ApproveOptions,
  type Caller,
  type CancelResult,
  type CapabilityRule,
  type Clock,
  type DispatchResult,
  type Grant,
  type Notification,
  type Notifier,
  type PreparedAction,
  type ProposeResult,
  type ReconcileInput,
  type ReportSignal,
  type Rung,
  type TrustEnvelope,
  type TrustStore,
} from './types.ts'

export interface TrustEngineOptions {
  store?: TrustStore
  clock?: Clock
  notifier?: Notifier
  rules?: CapabilityRule[]
  adapters?: ActionAdapter[]
  defaultRule?: CapabilityRule
  defaultPromoteAfter?: number
  defaultWaitWindowMs?: number
  defaultExpiresAfterMs?: number
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize)
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[key]
      if (v !== undefined) out[key] = canonicalize(v)
    }
    return out
  }
  return value
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input)
  const hash = await crypto.subtle.digest('SHA-256', bytes)
  return [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

function envelopeKey(tenant: string, actor: string, ruleId: string, scopeKey?: string | null): string {
  return scopeKey ? `${tenant}::${actor}::${ruleId}::${scopeKey}` : `${tenant}::${actor}::${ruleId}`
}

function mapStatusToOutcome(status: ActionStatus): ProposeResult['outcome'] {
  if (status === 'completed') return 'executed'
  if (status === 'unknown_outcome') return 'unknown_outcome'
  if (status === 'held') return 'held'
  if (status === 'cancelled' || status === 'denied' || status === 'rejected' || status === 'vetoed' || status === 'expired') {
    return 'denied'
  }
  return 'failed'
}

export class TrustEngine {
  private readonly store: TrustStore
  private readonly clock: Clock
  private readonly notifier?: Notifier
  private rules: CapabilityRule[]
  private readonly adapters = new Map<string, ActionAdapter>()
  private readonly defaultRule?: CapabilityRule
  private readonly defaultPromoteAfter: number
  private readonly defaultWaitWindowMs: number
  private readonly defaultExpiresAfterMs: number

  // Per-action serialization & active execution tracking for restart recovery.
  private readonly actionQueues = new Map<string, Promise<unknown>>()
  private readonly activeExecutions = new Set<string>()

  constructor(options: TrustEngineOptions = {}) {
    this.store = options.store ?? new MemoryStore()
    this.clock = options.clock ?? { now: () => Date.now() }
    this.notifier = options.notifier
    this.rules = [...(options.rules ?? [])]
    this.defaultRule = options.defaultRule
    this.defaultPromoteAfter = options.defaultPromoteAfter ?? 3
    this.defaultWaitWindowMs = options.defaultWaitWindowMs ?? 15 * 60_000
    this.defaultExpiresAfterMs = options.defaultExpiresAfterMs ?? 24 * 60 * 60_000
    for (const adapter of options.adapters ?? []) {
      this.registerAdapter(adapter)
    }
  }

  registerAdapter(adapter: ActionAdapter): void {
    this.adapters.set(adapter.tool, adapter)
  }

  listAdapters(): ActionAdapter[] {
    return [...this.adapters.values()]
  }

  getAdapter(tool: string): ActionAdapter | undefined {
    return this.adapters.get(tool)
  }

  setRules(rules: CapabilityRule[]): void {
    this.rules = [...rules]
  }

  getRules(): CapabilityRule[] {
    return [...this.rules]
  }

  private async notify(n: Omit<Notification, 'at'>): Promise<void> {
    if (!this.notifier) return
    await this.notifier.notify({ ...n, at: this.clock.now() })
  }

  private serializeAction<T>(actionId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.actionQueues.get(actionId) ?? Promise.resolve()
    const next = prev.then(fn, fn)
    const cleanup = next.then(
      () => {
        if (this.actionQueues.get(actionId) === cleanup) this.actionQueues.delete(actionId)
      },
      () => {
        if (this.actionQueues.get(actionId) === cleanup) this.actionQueues.delete(actionId)
      },
    )
    this.actionQueues.set(actionId, cleanup)
    return next
  }

  // --- Grants ---

  async createGrant(input: {
    grantId?: string
    token?: string
    tenant: string
    actor: string
    onBehalfOf?: string
    allowedTools?: string[]
    allowedRules?: string[]
    ceilingRung?: Rung | 'forbid'
    expiresAt?: number
  }): Promise<Grant> {
    const grant: Grant = {
      grantId: input.grantId ?? `grt_${crypto.randomUUID()}`,
      token: input.token ?? `tok_${crypto.randomUUID()}`,
      tenant: input.tenant,
      actor: input.actor,
      onBehalfOf: input.onBehalfOf,
      allowedTools: input.allowedTools ? [...input.allowedTools] : undefined,
      allowedRules: input.allowedRules ? [...input.allowedRules] : undefined,
      ceilingRung: input.ceilingRung,
      createdAt: this.clock.now(),
      expiresAt: input.expiresAt,
    }
    await this.store.saveGrant(grant)
    return grant
  }

  async authenticateToken(token: string, agentVersion?: string): Promise<Caller | null> {
    const grant = await this.store.getGrantByToken(token)
    if (!grant) return null
    const now = this.clock.now()
    if (grant.revokedAt !== undefined && grant.revokedAt !== null) return null
    if (grant.expiresAt !== undefined && grant.expiresAt !== null && now >= grant.expiresAt) return null
    return {
      tenant: grant.tenant,
      actor: grant.actor,
      onBehalfOf: grant.onBehalfOf,
      grantId: grant.grantId,
      agentVersion,
    }
  }

  async getGrant(grantId: string): Promise<Grant | undefined> {
    return this.store.getGrant(grantId)
  }

  async listGrants(tenant?: string): Promise<Grant[]> {
    return this.store.listGrants(tenant)
  }

  async revokeGrant(grantId: string, actor: string, reason = 'revoked'): Promise<Grant> {
    const grant = await this.store.getGrant(grantId)
    if (!grant) throw new Error(`Unknown grant: ${grantId}`)
    const now = this.clock.now()
    if (grant.revokedAt === undefined || grant.revokedAt === null) {
      grant.revokedAt = now
      grant.revokedReason = reason
      await this.store.saveGrant(grant)
    }
    // Cancel all currently held actions bound to this grant immediately.
    const held = await this.store.listActions({ grantId, status: 'held' })
    for (const action of held) {
      await this.serializeAction(action.id, async () => {
        const fresh = await this.store.getAction(action.id)
        if (!fresh || fresh.status !== 'held') return
        fresh.status = 'cancelled'
        fresh.eligibleAfter = null
        fresh.updatedAt = now
        fresh.error = reason
        fresh.events.push({
          at: now,
          type: 'cancelled_grant_revoked',
          attester: 'human',
          actor,
          detail: reason,
        })
        await this.store.saveAction(fresh)
      })
    }
    return grant
  }

  async syncGrantTightening(grantId: string, actor: string, reason = 'grant_policy_tightened'): Promise<void> {
    const grant = await this.store.getGrant(grantId)
    const now = this.clock.now()
    const invalid =
      !grant ||
      (grant.revokedAt !== undefined && grant.revokedAt !== null) ||
      (grant.expiresAt !== undefined && grant.expiresAt !== null && now >= grant.expiresAt) ||
      grant.ceilingRung === 'forbid'

    const held = await this.store.listActions({ grantId, status: 'held' })
    for (const action of held) {
      await this.serializeAction(action.id, async () => {
        const fresh = await this.store.getAction(action.id)
        if (!fresh || fresh.status !== 'held') return
        if (invalid) {
          fresh.status = 'cancelled'
          fresh.eligibleAfter = null
          fresh.updatedAt = now
          fresh.error = reason
          fresh.events.push({
            at: now,
            type: 'cancelled_grant_tightened',
            attester: 'human',
            actor,
            detail: reason,
          })
          await this.store.saveAction(fresh)
          return
        }
        if (grant.ceilingRung === 'ask_first' && fresh.supervisionRung === 'wait_then_act') {
          fresh.supervisionRung = 'ask_first'
          fresh.eligibleAfter = null
          fresh.updatedAt = now
          fresh.events.push({
            at: now,
            type: 'converted_to_ask_first',
            attester: 'system',
            actor,
            detail: reason,
          })
          await this.store.saveAction(fresh)
        }
      })
    }

    if (grant?.ceilingRung) {
      const envelopes = await this.store.listEnvelopes(grant.tenant)
      for (const env of envelopes) {
        if (env.actor !== grant.actor) continue
        let changed = false
        if (grant.ceilingRung === 'forbid') {
          if (env.promotionCandidate) {
            env.promotionCandidate = null
            changed = true
          }
        } else {
          const capIdx = rungIndex(grant.ceilingRung)
          if (rungIndex(env.currentRung) > capIdx) {
            const prev = env.currentRung
            env.currentRung = grant.ceilingRung
            env.cleanStreak = 0
            env.qualifyingKeys = []
            env.qualifyingActionIds = []
            env.promotionCandidate = null
            env.events.push({
              at: now,
              type: 'capped_by_grant',
              actor,
              fromRung: prev,
              toRung: grant.ceilingRung,
              detail: reason,
            })
            changed = true
          } else if (env.promotionCandidate && rungIndex(env.promotionCandidate.nextRung) > capIdx) {
            env.promotionCandidate = null
            changed = true
          }
        }
        if (changed) {
          env.updatedAt = now
          await this.store.saveEnvelope(env)
        }
      }
    }
  }

  // --- Envelopes ---

  private async getOrCreateEnvelope(
    caller: Caller,
    rule: CapabilityRule,
    scopeKey?: string | null,
    grant?: Grant,
  ): Promise<TrustEnvelope> {
    const id = envelopeKey(caller.tenant, caller.actor, rule.id, scopeKey)
    const existing = await this.store.getEnvelope(id)
    if (existing) {
      if (caller.grantId && existing.grantId !== caller.grantId) {
        existing.grantId = caller.grantId
        existing.updatedAt = this.clock.now()
        await this.store.saveEnvelope(existing)
      }
      return existing
    }
    const now = this.clock.now()
    const ruleCeiling = rule.ceilingRung ?? rule.startRung ?? 'ask_first'
    const grantCap = grant?.ceilingRung && grant.ceilingRung !== 'forbid' ? grant.ceilingRung : undefined
    const ceiling = grantCap ? minRung(ruleCeiling, grantCap) : ruleCeiling
    const start = minRung(rule.startRung ?? 'ask_first', ceiling)
    const created: TrustEnvelope = {
      id,
      tenant: caller.tenant,
      actor: caller.actor,
      grantId: caller.grantId ?? null,
      ruleId: rule.id,
      scopeKey: scopeKey ?? null,
      tool: rule.tool,
      state: 'active',
      currentRung: start,
      suspendedFromRung: null,
      suspendedReason: null,
      qualifiedVersion: caller.agentVersion ?? null,
      cleanStreak: 0,
      qualifyingKeys: [],
      qualifyingActionIds: [],
      promotionCandidate: null,
      restoreCandidate: null,
      createdAt: now,
      updatedAt: now,
      events: [{ at: now, type: 'created', toRung: start }],
    }
    await this.store.saveEnvelope(created)
    return created
  }

  async getEnvelope(id: string): Promise<TrustEnvelope | undefined> {
    return this.store.getEnvelope(id)
  }

  async listEnvelopes(tenant?: string): Promise<TrustEnvelope[]> {
    return this.store.listEnvelopes(tenant)
  }

  private async suspendEnvelopeForDrift(
    envelope: TrustEnvelope,
    newVersion: string,
    now: number,
  ): Promise<void> {
    if (envelope.state === 'suspended') return
    if (envelope.currentRung === 'ask_first') {
      // No earned autonomy above ask_first to suspend; reset stale streak and update baseline.
      envelope.cleanStreak = 0
      envelope.qualifyingKeys = []
      envelope.qualifyingActionIds = []
      envelope.promotionCandidate = null
      envelope.qualifiedVersion = newVersion
      envelope.updatedAt = now
      envelope.events.push({
        at: now,
        type: 'version_baseline_updated',
        detail: `version changed to ${newVersion}`,
      })
      await this.store.saveEnvelope(envelope)
      return
    }
    envelope.state = 'suspended'
    envelope.suspendedFromRung = envelope.currentRung
    envelope.suspendedReason = `agent_version changed from ${envelope.qualifiedVersion ?? 'unknown'} to ${newVersion}`
    envelope.restoreCandidate = null
    envelope.promotionCandidate = null
    envelope.updatedAt = now
    envelope.events.push({
      at: now,
      type: 'suspended',
      fromRung: envelope.currentRung,
      toRung: 'ask_first',
      detail: envelope.suspendedReason,
    })
    await this.store.saveEnvelope(envelope)
    await this.convertInFlightWaitActions(envelope.id, now, 'envelope_suspended_version_drift')
    await this.notify({
      type: 'suspended',
      tenant: envelope.tenant,
      envelopeId: envelope.id,
      summary: `${envelope.actor} suspended on ${envelope.ruleId}: ${envelope.suspendedReason}`,
    })
  }

  private async demoteEnvelope(
    envelope: TrustEnvelope,
    actor: string,
    reason: string,
    now: number,
  ): Promise<void> {
    const prev = envelope.currentRung
    envelope.state = 'active'
    envelope.currentRung = 'ask_first'
    envelope.suspendedFromRung = null
    envelope.suspendedReason = null
    envelope.cleanStreak = 0
    envelope.qualifyingKeys = []
    envelope.qualifyingActionIds = []
    envelope.promotionCandidate = null
    envelope.restoreCandidate = null
    envelope.updatedAt = now
    envelope.events.push({
      at: now,
      type: 'demoted',
      actor,
      fromRung: prev,
      toRung: 'ask_first',
      detail: reason,
    })
    await this.store.saveEnvelope(envelope)
    await this.convertInFlightWaitActions(envelope.id, now, `step_down: ${reason}`)
    await this.notify({
      type: 'step_down',
      tenant: envelope.tenant,
      envelopeId: envelope.id,
      summary: `${envelope.actor} stepped down to ask_first on ${envelope.ruleId}: ${reason}`,
    })
  }

  private async convertInFlightWaitActions(envelopeId: string, now: number, reason: string): Promise<void> {
    const held = await this.store.listActions({ envelopeId, status: 'held' })
    for (const action of held) {
      if (action.supervisionRung !== 'wait_then_act') continue
      await this.serializeAction(action.id, async () => {
        const fresh = await this.store.getAction(action.id)
        if (!fresh || fresh.status !== 'held' || fresh.supervisionRung !== 'wait_then_act') return
        fresh.supervisionRung = 'ask_first'
        fresh.eligibleAfter = null
        fresh.updatedAt = now
        fresh.events.push({
          at: now,
          type: 'converted_to_ask_first',
          attester: 'system',
          detail: reason,
        })
        await this.store.saveAction(fresh)
      })
    }
  }

  async stepDown(envelopeId: string, actor: string, reason = 'manual_step_down'): Promise<TrustEnvelope> {
    const envelope = await this.store.getEnvelope(envelopeId)
    if (!envelope) throw new Error(`Unknown envelope: ${envelopeId}`)
    await this.demoteEnvelope(envelope, actor, reason, this.clock.now())
    return (await this.store.getEnvelope(envelopeId))!
  }

  async blockEnvelope(envelopeId: string, actor: string, reason = 'blocked_by_operator'): Promise<TrustEnvelope> {
    const envelope = await this.store.getEnvelope(envelopeId)
    if (!envelope) throw new Error(`Unknown envelope: ${envelopeId}`)
    const now = this.clock.now()
    const prev = envelope.currentRung
    envelope.state = 'blocked'
    envelope.currentRung = 'ask_first'
    envelope.suspendedFromRung = null
    envelope.suspendedReason = reason
    envelope.cleanStreak = 0
    envelope.qualifyingKeys = []
    envelope.qualifyingActionIds = []
    envelope.promotionCandidate = null
    envelope.restoreCandidate = null
    envelope.updatedAt = now
    envelope.events.push({
      at: now,
      type: 'blocked',
      actor,
      fromRung: prev,
      toRung: 'ask_first',
      detail: reason,
    })
    await this.store.saveEnvelope(envelope)
    const held = await this.store.listActions({ envelopeId: envelope.id, status: 'held' })
    for (const action of held) {
      await this.serializeAction(action.id, async () => {
        const fresh = await this.store.getAction(action.id)
        if (!fresh || fresh.status !== 'held') return
        fresh.status = 'cancelled'
        fresh.eligibleAfter = null
        fresh.updatedAt = now
        fresh.error = reason
        fresh.events.push({
          at: now,
          type: 'cancelled_envelope_blocked',
          attester: 'human',
          actor,
          detail: reason,
        })
        await this.store.saveAction(fresh)
      })
    }
    return envelope
  }

  async unblockEnvelope(envelopeId: string, actor: string, reason = 'unblocked_by_operator'): Promise<TrustEnvelope> {
    const envelope = await this.store.getEnvelope(envelopeId)
    if (!envelope) throw new Error(`Unknown envelope: ${envelopeId}`)
    const now = this.clock.now()
    envelope.state = 'active'
    envelope.currentRung = 'ask_first'
    envelope.suspendedFromRung = null
    envelope.suspendedReason = null
    envelope.cleanStreak = 0
    envelope.qualifyingKeys = []
    envelope.qualifyingActionIds = []
    envelope.promotionCandidate = null
    envelope.restoreCandidate = null
    envelope.updatedAt = now
    envelope.events.push({
      at: now,
      type: 'unblocked',
      actor,
      toRung: 'ask_first',
      detail: reason,
    })
    await this.store.saveEnvelope(envelope)
    return envelope
  }

  async setRung(envelopeId: string, rung: Rung, actor: string, reason = 'manual_set_rung'): Promise<TrustEnvelope> {
    const envelope = await this.store.getEnvelope(envelopeId)
    if (!envelope) throw new Error(`Unknown envelope: ${envelopeId}`)
    const rule = this.rules.find((r) => r.id === envelope.ruleId)
    if (!rule) throw new Error(`Rule not found: ${envelope.ruleId}`)
    if (rule.effect === 'forbid') throw new Error(`Rule ${rule.id} is forbidden`)
    const grant = envelope.grantId ? await this.store.getGrant(envelope.grantId) : undefined
    if (grant?.ceilingRung === 'forbid') throw new Error(`Grant ceiling forbids ${rule.id}`)
    const ruleCeiling = rule.ceilingRung ?? rule.startRung ?? 'ask_first'
    const ceiling = grant?.ceilingRung ? minRung(ruleCeiling, grant.ceilingRung) : ruleCeiling
    if (rungIndex(rung) > rungIndex(ceiling)) {
      throw new Error(`Requested rung ${rung} exceeds ceiling ${ceiling}`)
    }
    const now = this.clock.now()
    const prev = envelope.currentRung
    const lowered = rungIndex(rung) < rungIndex(prev)
    envelope.state = 'active'
    envelope.currentRung = rung
    envelope.suspendedFromRung = null
    envelope.suspendedReason = null
    envelope.promotionCandidate = null
    envelope.restoreCandidate = null
    if (lowered) {
      envelope.cleanStreak = 0
      envelope.qualifyingKeys = []
      envelope.qualifyingActionIds = []
    }
    envelope.updatedAt = now
    envelope.events.push({
      at: now,
      type: 'rung_set_manually',
      actor,
      fromRung: prev,
      toRung: rung,
      detail: reason,
    })
    await this.store.saveEnvelope(envelope)
    if (rung === 'ask_first') {
      await this.convertInFlightWaitActions(envelope.id, now, reason)
    }
    return envelope
  }

  async confirmStepUp(envelopeId: string, approver: string): Promise<TrustEnvelope> {
    const envelope = await this.store.getEnvelope(envelopeId)
    if (!envelope) throw new Error(`Unknown envelope: ${envelopeId}`)
    if (envelope.state === 'blocked') {
      throw new Error(`Envelope ${envelopeId} is blocked`)
    }
    const rule = this.rules.find((r) => r.id === envelope.ruleId)
    if (!rule || rule.effect === 'forbid') {
      throw new Error(`Rule ${envelope.ruleId} is forbidden or missing`)
    }
    const grant = envelope.grantId ? await this.store.getGrant(envelope.grantId) : undefined
    if (grant?.ceilingRung === 'forbid') {
      throw new Error(`Grant ceiling forbids stepping up ${envelope.ruleId}`)
    }
    const now = this.clock.now()
    const ruleCeiling = rule.ceilingRung ?? rule.startRung ?? 'ask_first'
    const ceiling = grant?.ceilingRung ? minRung(ruleCeiling, grant.ceilingRung) : ruleCeiling

    if (envelope.state === 'suspended') {
      if (!envelope.restoreCandidate) {
        throw new Error(`Envelope ${envelopeId} is suspended and has no verified restore run yet`)
      }
      const target = minRung(ceiling, envelope.restoreCandidate.targetRung)
      const prev = envelope.currentRung
      envelope.state = 'active'
      envelope.currentRung = target
      envelope.suspendedFromRung = null
      envelope.suspendedReason = null
      if (envelope.restoreCandidate.newVersion) {
        envelope.qualifiedVersion = envelope.restoreCandidate.newVersion
      }
      envelope.restoreCandidate = null
      envelope.updatedAt = now
      envelope.events.push({
        at: now,
        type: 'restored',
        actor: approver,
        fromRung: prev,
        toRung: target,
        detail: `restored after clean verified run on version ${envelope.qualifiedVersion ?? 'unknown'}`,
      })
      await this.store.saveEnvelope(envelope)
      return envelope
    }

    if (!envelope.promotionCandidate) {
      throw new Error(`Envelope ${envelopeId} is not ready for promotion`)
    }
    const target = minRung(ceiling, envelope.promotionCandidate.nextRung)
    if (rungIndex(target) <= rungIndex(envelope.currentRung)) {
      envelope.promotionCandidate = null
      envelope.updatedAt = now
      await this.store.saveEnvelope(envelope)
      throw new Error(`Policy ceiling ${ceiling} does not allow stepping up from ${envelope.currentRung}`)
    }
    const prev = envelope.currentRung
    envelope.currentRung = target
    envelope.cleanStreak = 0
    envelope.qualifyingKeys = []
    envelope.qualifyingActionIds = []
    envelope.promotionCandidate = null
    envelope.updatedAt = now
    envelope.events.push({
      at: now,
      type: 'promoted',
      actor: approver,
      fromRung: prev,
      toRung: target,
    })
    await this.store.saveEnvelope(envelope)
    return envelope
  }

  // --- Actions: Propose, Approve, Reject, Veto, Tick, Report, Reconcile ---

  async propose(caller: Caller, tool: string, args: Record<string, unknown>): Promise<ProposeResult> {
    const now = this.clock.now()

    // 1. Validate grant if caller carries a grantId.
    let grant: Grant | undefined
    if (caller.grantId) {
      grant = await this.store.getGrant(caller.grantId)
      const check = validateGrant(grant, now, tool, undefined, caller.tenant)
      if (!check.ok) {
        const denied = await this.createDeniedAction(caller, tool, args, 'grant_check', check.reason, now)
        return { outcome: 'denied', action: denied, reason: check.reason }
      }
    }

    // 2. Locate adapter and prepare normalized facts/payload.
    const adapter = this.adapters.get(tool)
    if (!adapter) {
      const denied = await this.createDeniedAction(caller, tool, args, 'unknown_tool', `Unknown tool: ${tool}`, now)
      return { outcome: 'denied', action: denied, reason: `Unknown tool: ${tool}` }
    }

    let prepared: PreparedAction
    try {
      prepared = adapter.prepare
        ? await adapter.prepare(args, { caller, now })
        : {
            facts: { ...args },
            summary: `${tool}(${JSON.stringify(args)})`,
            payload: args,
          }
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'prepare_failed'
      const denied = await this.createDeniedAction(caller, tool, args, 'prepare_error', reason, now)
      return { outcome: 'denied', action: denied, reason }
    }

    if (prepared.invalidReason) {
      const denied = await this.createDeniedAction(
        caller,
        tool,
        args,
        'invalid_args',
        prepared.invalidReason,
        now,
      )
      return { outcome: 'denied', action: denied, reason: prepared.invalidReason }
    }

    // 2b. Optional caller-supplied proposal idempotency deduplication (before creating a duplicate held action).
    if (prepared.proposalKey) {
      const existing = await this.findByProposalKey(caller.tenant, caller.actor, prepared.proposalKey)
      if (existing) {
        return {
          outcome: mapStatusToOutcome(existing.status),
          action: existing,
          duplicate: true,
        }
      }
    }

    // 3. Match ordered capability rule against adapter-derived facts (never agent labels).
    const rule = matchRule(this.rules, tool, prepared.facts, caller, this.defaultRule)
    const scopeKey = rule.scopeKey ? (rule.scopeKey(prepared.facts, caller) ?? null) : null

    if (grant) {
      const ruleCheck = validateGrant(grant, now, tool, rule.id, caller.tenant)
      if (!ruleCheck.ok) {
        const denied = await this.createDeniedAction(
          caller,
          tool,
          args,
          rule.id,
          ruleCheck.reason,
          now,
          prepared,
          scopeKey,
        )
        return { outcome: 'denied', action: denied, reason: ruleCheck.reason }
      }
    }

    if (rule.effect === 'forbid') {
      const denied = await this.createDeniedAction(
        caller,
        tool,
        args,
        rule.id,
        `Forbidden by rule ${rule.id}`,
        now,
        prepared,
        scopeKey,
      )
      return { outcome: 'denied', action: denied, reason: `Forbidden by rule ${rule.id}` }
    }

    // 4. Load envelope and check version drift deterministically.
    const envelope = await this.getOrCreateEnvelope(caller, rule, scopeKey, grant)
    if (
      envelope.state !== 'blocked' &&
      caller.agentVersion &&
      envelope.qualifiedVersion &&
      caller.agentVersion !== envelope.qualifiedVersion
    ) {
      await this.suspendEnvelopeForDrift(envelope, caller.agentVersion, now)
    } else if (caller.agentVersion && !envelope.qualifiedVersion) {
      envelope.qualifiedVersion = caller.agentVersion
      envelope.updatedAt = now
      await this.store.saveEnvelope(envelope)
    }

    const effective = computeEffectiveRung(rule, grant, envelope)
    if (effective === 'forbid') {
      const reason =
        envelope.state === 'blocked'
          ? `Blocked envelope ${envelope.id}`
          : grant?.ceilingRung === 'forbid'
            ? 'Forbidden by grant ceiling'
            : `Forbidden by rule ${rule.id}`
      const denied = await this.createDeniedAction(
        caller,
        tool,
        args,
        rule.id,
        reason,
        now,
        prepared,
        scopeKey,
      )
      return { outcome: 'denied', action: denied, reason }
    }

    // 5. Build immutable action spec & digest.
    const actionId = `act_${crypto.randomUUID()}`
    const idempotencyKey = prepared.idempotencyKey ?? `idem_${actionId}`
    const dedupKey = prepared.dedupKey ?? actionId
    const specBase = {
      tool,
      args,
      payload: prepared.payload,
      facts: prepared.facts,
      summary: prepared.summary,
      preconditions: prepared.preconditions,
      ...(prepared.proposalKey ? { proposalKey: prepared.proposalKey } : {}),
      idempotencyKey,
      dedupKey,
      ruleId: rule.id,
      ...(scopeKey ? { scopeKey } : {}),
      caller,
    }
    const digest = await sha256Hex(JSON.stringify(canonicalize(specBase)))
    const expiresAt = now + (rule.expiresAfterMs ?? this.defaultExpiresAfterMs)
    const waitMs = rule.waitWindowMs ?? this.defaultWaitWindowMs
    const eligibleAfter = effective === 'wait_then_act' ? now + waitMs : null

    const events: ActionEvent[] = [
      {
        at: now,
        type: 'proposed',
        attester: 'system',
        actor: caller.actor,
        detail: `${rule.id} -> ${effective}`,
      },
    ]

    const action: Action = {
      id: actionId,
      tenant: caller.tenant,
      envelopeId: envelope.id,
      spec: { ...specBase, digest },
      status: 'held',
      supervisionRung: effective,
      createdAt: now,
      updatedAt: now,
      eligibleAfter,
      expiresAt,
      approvedBy: null,
      approvedAt: null,
      result: undefined,
      error: null,
      verification: null,
      events,
    }

    if (effective === 'ask_first' || effective === 'wait_then_act') {
      action.events.push({
        at: now,
        type: effective === 'wait_then_act' ? 'held_wait_then_act' : 'held_ask_first',
        attester: 'system',
        detail: prepared.summary,
      })
      await this.store.saveAction(action)
      await this.notify({
        type: effective === 'wait_then_act' ? 'wait_then_act' : 'held',
        tenant: action.tenant,
        actionId: action.id,
        envelopeId: envelope.id,
        summary: prepared.summary,
      })
      return { outcome: 'held', action, reason: `Requires ${effective}` }
    }

    // Immediate execution for act_and_report or auto.
    await this.store.saveAction(action)
    const dispatched = await this.dispatch(action.id, { mode: 'immediate' })
    const final = dispatched.action
    if (effective === 'act_and_report') {
      await this.notify({
        type: 'receipt',
        tenant: final.tenant,
        actionId: final.id,
        envelopeId: envelope.id,
        summary: `${prepared.summary} -> ${final.status}`,
      })
    }
    const outcome =
      final.status === 'completed'
        ? 'executed'
        : final.status === 'unknown_outcome'
          ? 'unknown_outcome'
          : final.status === 'held'
            ? 'held'
            : final.status === 'cancelled' || final.status === 'denied'
              ? 'denied'
              : 'failed'
    return { outcome, action: final, reason: final.error ?? undefined }
  }

  private async findByProposalKey(
    tenant: string,
    actor: string,
    proposalKey: string,
  ): Promise<Action | undefined> {
    if (this.store.findActionByProposalKey) {
      const found = await this.store.findActionByProposalKey(tenant, actor, proposalKey)
      return this.recoverIfOrphaned(found)
    }
    const all = await this.store.listActions({ tenant })
    for (const a of all) {
      if (a.spec.caller.actor === actor && a.spec.proposalKey === proposalKey && a.status !== 'denied') {
        return this.recoverIfOrphaned(a)
      }
    }
    return undefined
  }

  private async createDeniedAction(
    caller: Caller,
    tool: string,
    args: Record<string, unknown>,
    ruleId: string,
    reason: string,
    now: number,
    prepared?: PreparedAction,
    scopeKey?: string | null,
  ): Promise<Action> {
    const actionId = `act_${crypto.randomUUID()}`
    const specBase = {
      tool,
      args,
      payload: prepared?.payload ?? args,
      facts: prepared?.facts ?? {},
      summary: prepared?.summary ?? `${tool} (denied)`,
      preconditions: prepared?.preconditions,
      ...(prepared?.proposalKey ? { proposalKey: prepared.proposalKey } : {}),
      idempotencyKey: `idem_${actionId}`,
      dedupKey: actionId,
      ruleId,
      ...(scopeKey ? { scopeKey } : {}),
      caller,
    }
    const digest = await sha256Hex(JSON.stringify(canonicalize(specBase)))
    const action: Action = {
      id: actionId,
      tenant: caller.tenant,
      envelopeId: envelopeKey(caller.tenant, caller.actor, ruleId, scopeKey),
      spec: { ...specBase, digest },
      status: 'denied',
      supervisionRung: 'forbid',
      createdAt: now,
      updatedAt: now,
      eligibleAfter: null,
      expiresAt: null,
      approvedBy: null,
      approvedAt: null,
      error: reason,
      verification: null,
      events: [
        { at: now, type: 'proposed', attester: 'system', actor: caller.actor },
        { at: now, type: 'denied', attester: 'system', detail: reason },
      ],
    }
    await this.store.saveAction(action)
    return action
  }

  async approve(actionId: string, approver: string, options?: ApproveOptions): Promise<DispatchResult> {
    return this.dispatch(actionId, {
      mode: 'approval',
      actor: approver,
      expectedDigest: options?.expectedDigest,
    })
  }

  async cancel(actionId: string, actor: string, reason = 'cancelled_by_caller'): Promise<CancelResult> {
    return this.serializeAction(actionId, async () => {
      const action = await this.recoverIfOrphaned(await this.store.getAction(actionId))
      if (!action) throw new Error(`Unknown action: ${actionId}`)
      if (action.status === 'cancelled') return { action, alreadyCancelled: true }
      if (action.status !== 'held') {
        throw new Error(`Action ${actionId} is ${action.status} and cannot be cancelled`)
      }
      const now = this.clock.now()
      action.status = 'cancelled'
      action.eligibleAfter = null
      action.updatedAt = now
      action.error = reason
      action.events.push({
        at: now,
        type: 'cancelled_by_caller',
        attester: 'system',
        actor,
        detail: reason,
      })
      await this.store.saveAction(action)
      return { action, alreadyCancelled: false }
    })
  }

  async nextWakeAt(): Promise<number | null> {
    const held = await this.store.listActions({ status: 'held' })
    let earliest: number | null = null
    for (const a of held) {
      if (a.supervisionRung === 'wait_then_act' && a.eligibleAfter !== undefined && a.eligibleAfter !== null) {
        if (earliest === null || a.eligibleAfter < earliest) earliest = a.eligibleAfter
      }
      if (a.expiresAt !== undefined && a.expiresAt !== null) {
        if (earliest === null || a.expiresAt < earliest) earliest = a.expiresAt
      }
    }
    return earliest
  }

  async reject(actionId: string, reviewer: string, reason = 'rejected'): Promise<Action> {
    return this.serializeAction(actionId, async () => {
      const action = await this.recoverIfOrphaned(await this.store.getAction(actionId))
      if (!action) throw new Error(`Unknown action: ${actionId}`)
      if (action.status !== 'held') return action
      const now = this.clock.now()
      action.status = 'rejected'
      action.eligibleAfter = null
      action.updatedAt = now
      action.error = reason
      action.events.push({
        at: now,
        type: 'rejected',
        attester: 'human',
        actor: reviewer,
        detail: reason,
      })
      await this.store.saveAction(action)
      const envelope = await this.store.getEnvelope(action.envelopeId)
      if (envelope) await this.demoteEnvelope(envelope, reviewer, `action rejected: ${reason}`, now)
      return action
    })
  }

  async veto(actionId: string, reviewer: string, reason = 'vetoed'): Promise<Action> {
    return this.serializeAction(actionId, async () => {
      const action = await this.recoverIfOrphaned(await this.store.getAction(actionId))
      if (!action) throw new Error(`Unknown action: ${actionId}`)
      if (action.status !== 'held') return action
      const now = this.clock.now()
      action.status = 'vetoed'
      action.eligibleAfter = null
      action.updatedAt = now
      action.error = reason
      action.events.push({
        at: now,
        type: 'vetoed',
        attester: 'human',
        actor: reviewer,
        detail: reason,
      })
      await this.store.saveAction(action)
      const envelope = await this.store.getEnvelope(action.envelopeId)
      if (envelope) await this.demoteEnvelope(envelope, reviewer, `action vetoed: ${reason}`, now)
      return action
    })
  }

  async tick(): Promise<{ expired: string[]; dispatched: string[]; converted: string[] }> {
    const now = this.clock.now()
    const expired: string[] = []
    const dispatched: string[] = []
    const converted: string[] = []

    // Recover any orphaned in-flight executions from a prior crash first.
    const executing = await this.store.listActions({ status: 'executing' })
    for (const a of executing) {
      await this.recoverIfOrphaned(a)
    }

    const held = await this.store.listActions({ status: 'held' })
    for (const a of held) {
      if (a.expiresAt !== undefined && a.expiresAt !== null && now >= a.expiresAt) {
        await this.serializeAction(a.id, async () => {
          const fresh = await this.store.getAction(a.id)
          if (!fresh || fresh.status !== 'held') return
          fresh.status = 'expired'
          fresh.eligibleAfter = null
          fresh.updatedAt = now
          fresh.error = 'expired'
          fresh.events.push({ at: now, type: 'expired', attester: 'system' })
          await this.store.saveAction(fresh)
          expired.push(fresh.id)
        })
        continue
      }
      if (
        a.supervisionRung === 'wait_then_act' &&
        a.eligibleAfter !== undefined &&
        a.eligibleAfter !== null &&
        now >= a.eligibleAfter
      ) {
        const res = await this.dispatch(a.id, { mode: 'timer' })
        if (res.convertedToAskFirst) converted.push(a.id)
        else if (!res.alreadyProcessed) dispatched.push(a.id)
      }
    }
    return { expired, dispatched, converted }
  }

  async report(actionId: string, signal: ReportSignal): Promise<Action> {
    return this.serializeAction(actionId, async () => {
      const action = await this.recoverIfOrphaned(await this.store.getAction(actionId))
      if (!action) throw new Error(`Unknown action: ${actionId}`)
      const now = this.clock.now()
      action.updatedAt = now
      action.events.push({
        at: now,
        type: `reported_${signal.status}`,
        attester: signal.attester,
        actor: signal.actor,
        detail: signal.detail,
      })

      const envelope = await this.store.getEnvelope(action.envelopeId)

      // Golden rule: failures/anomalies from ANY attester (including self_reported) demote immediately.
      if (signal.status === 'failed' || signal.status === 'anomaly') {
        if (action.status === 'completed') {
          action.verification = {
            status: 'failed',
            detail: signal.detail ?? `reported ${signal.status} by ${signal.attester}`,
          }
        }
        await this.store.saveAction(action)
        if (envelope) {
          await this.demoteEnvelope(
            envelope,
            signal.actor ?? signal.attester,
            signal.detail ?? `reported ${signal.status} (${signal.attester})`,
            now,
          )
        }
        return action
      }

      // Golden rule: self_reported 'ok' NEVER raises a rung or increments cleanStreak.
      if (signal.attester === 'self_reported') {
        await this.store.saveAction(action)
        return action
      }

      // Independent async verifier reporting ok.
      action.verification = {
        status: 'verified',
        attester: signal.attester,
        detail: signal.detail,
      }
      await this.store.saveAction(action)
      if (action.status === 'completed' && envelope) {
        const liveRule = matchRule(
          this.rules,
          action.spec.tool,
          action.spec.facts,
          action.spec.caller,
          this.defaultRule,
        )
        const grant = action.spec.caller.grantId
          ? await this.store.getGrant(action.spec.caller.grantId)
          : undefined
        await this.recordQualifyingSuccess(envelope, liveRule, action, now, grant)
      }
      return action
    })
  }

  async reconcile(actionId: string, input: ReconcileInput): Promise<Action> {
    return this.serializeAction(actionId, async () => {
      const action = await this.recoverIfOrphaned(await this.store.getAction(actionId))
      if (!action) throw new Error(`Unknown action: ${actionId}`)
      if (action.status !== 'unknown_outcome') {
        throw new Error(`Action ${actionId} is ${action.status}, not unknown_outcome`)
      }
      const now = this.clock.now()
      action.status = input.outcome
      action.updatedAt = now
      if (input.outcome === 'completed') {
        action.result = input.result
        action.error = null
      } else {
        action.error = input.detail ?? 'reconciled_failed'
      }
      action.events.push({
        at: now,
        type: `reconciled_${input.outcome}`,
        attester: 'human',
        actor: input.actor,
        detail: input.detail,
      })
      await this.store.saveAction(action)
      if (input.outcome === 'failed') {
        const envelope = await this.store.getEnvelope(action.envelopeId)
        if (envelope) {
          await this.demoteEnvelope(envelope, input.actor, input.detail ?? 'reconciled_failed', now)
        }
      }
      return action
    })
  }

  async getAction(id: string): Promise<Action | undefined> {
    const a = await this.store.getAction(id)
    return this.recoverIfOrphaned(a)
  }

  async listActions(filter?: {
    tenant?: string
    status?: ActionStatus
    envelopeId?: string
    grantId?: string
  }): Promise<Action[]> {
    const rows = await this.store.listActions(filter)
    const out: Action[] = []
    for (const a of rows) {
      const recovered = await this.recoverIfOrphaned(a)
      if (recovered && (!filter?.status || recovered.status === filter.status)) out.push(recovered)
    }
    return out
  }

  private async recoverIfOrphaned(action: Action | undefined): Promise<Action | undefined> {
    if (!action || action.status !== 'executing' || this.activeExecutions.has(action.id)) {
      return action
    }
    const now = this.clock.now()
    action.status = 'unknown_outcome'
    action.updatedAt = now
    action.error = 'execution_interrupted_before_completion'
    action.events.push({
      at: now,
      type: 'execution_interrupted_unknown_outcome',
      attester: 'system',
      detail: 'Process restarted while action was executing; reconcile before retrying',
    })
    await this.store.saveAction(action)
    return action
  }

  private async dispatch(
    actionId: string,
    trigger:
      | { mode: 'approval'; actor: string; expectedDigest?: string }
      | { mode: 'timer' }
      | { mode: 'immediate' },
  ): Promise<DispatchResult> {
    return this.serializeAction(actionId, async () => {
      const action = await this.recoverIfOrphaned(await this.store.getAction(actionId))
      if (!action) throw new Error(`Unknown action: ${actionId}`)

      // Idempotency: never execute twice if already terminal or executing.
      if (TERMINAL_STATUSES.has(action.status) || action.status === 'executing') {
        return { action, alreadyProcessed: true }
      }

      if (
        trigger.mode === 'approval' &&
        trigger.expectedDigest !== undefined &&
        action.spec.digest !== trigger.expectedDigest
      ) {
        throw new Error('digest_mismatch')
      }

      const now = this.clock.now()

      // 1. Expiry re-check.
      if (action.expiresAt !== undefined && action.expiresAt !== null && now >= action.expiresAt) {
        action.status = 'expired'
        action.eligibleAfter = null
        action.updatedAt = now
        action.error = 'expired'
        action.events.push({ at: now, type: 'expired', attester: 'system' })
        await this.store.saveAction(action)
        return { action }
      }

      // 2. Grant re-check.
      let grant: Grant | undefined
      if (action.spec.caller.grantId) {
        grant = await this.store.getGrant(action.spec.caller.grantId)
        const grantCheck = validateGrant(grant, now, action.spec.tool, undefined, action.tenant)
        if (!grantCheck.ok) {
          action.status = 'cancelled'
          action.eligibleAfter = null
          action.updatedAt = now
          action.error = grantCheck.reason
          action.events.push({
            at: now,
            type: 'cancelled_grant_invalid',
            attester: 'system',
            detail: grantCheck.reason,
          })
          await this.store.saveAction(action)
          return { action }
        }
      }

      // 3. Re-evaluate LIVE policy rules against immutable prepared facts.
      const liveRule = matchRule(
        this.rules,
        action.spec.tool,
        action.spec.facts,
        action.spec.caller,
        this.defaultRule,
      )

      if (grant) {
        const ruleCheck = validateGrant(grant, now, action.spec.tool, liveRule.id, action.tenant)
        if (!ruleCheck.ok) {
          action.status = 'cancelled'
          action.eligibleAfter = null
          action.updatedAt = now
          action.error = ruleCheck.reason
          action.events.push({
            at: now,
            type: 'cancelled_grant_rule_invalid',
            attester: 'system',
            detail: ruleCheck.reason,
          })
          await this.store.saveAction(action)
          return { action }
        }
      }

      if (liveRule.effect === 'forbid') {
        action.status = 'cancelled'
        action.eligibleAfter = null
        action.updatedAt = now
        action.error = `policy_tightened_to_forbid:${liveRule.id}`
        action.events.push({
          at: now,
          type: 'cancelled_policy_forbid',
          attester: 'system',
          detail: liveRule.id,
        })
        await this.store.saveAction(action)
        return { action }
      }

      // 4. Re-check live envelope (drift, step-down, ceiling tightening).
      const liveScopeKey = liveRule.scopeKey
        ? (liveRule.scopeKey(action.spec.facts, action.spec.caller) ?? null)
        : null
      const envelope = await this.getOrCreateEnvelope(action.spec.caller, liveRule, liveScopeKey, grant)
      if (
        envelope.state !== 'blocked' &&
        action.spec.caller.agentVersion &&
        envelope.qualifiedVersion &&
        action.spec.caller.agentVersion !== envelope.qualifiedVersion
      ) {
        await this.suspendEnvelopeForDrift(envelope, action.spec.caller.agentVersion, now)
      }

      const liveEffective = computeEffectiveRung(liveRule, grant, envelope)
      if (liveEffective === 'forbid') {
        action.status = 'cancelled'
        action.eligibleAfter = null
        action.updatedAt = now
        action.error = 'policy_forbid'
        action.events.push({ at: now, type: 'cancelled_policy_forbid', attester: 'system' })
        await this.store.saveAction(action)
        return { action }
      }

      if (trigger.mode === 'timer') {
        // Step-up NEVER loosens an in-flight ask_first action.
        if (action.supervisionRung !== 'wait_then_act') {
          return { action, alreadyProcessed: true }
        }
        // Step-down, suspension, or policy tightening converts wait_then_act -> ask_first.
        if (liveEffective === 'ask_first') {
          action.supervisionRung = 'ask_first'
          action.eligibleAfter = null
          action.updatedAt = now
          action.events.push({
            at: now,
            type: 'converted_to_ask_first',
            attester: 'system',
            detail: 'live supervision tightened to ask_first before timer execution',
          })
          await this.store.saveAction(action)
          return { action, convertedToAskFirst: true }
        }
      }

      // 5. Adapter precondition check right before claim.
      const adapter = this.adapters.get(action.spec.tool)
      if (!adapter) {
        action.status = 'cancelled'
        action.eligibleAfter = null
        action.updatedAt = now
        action.error = `missing_adapter:${action.spec.tool}`
        action.events.push({ at: now, type: 'cancelled_missing_adapter', attester: 'system' })
        await this.store.saveAction(action)
        return { action }
      }

      if (adapter.checkPreconditions) {
        const pre = await adapter.checkPreconditions(action, { now })
        if (!pre.ok) {
          action.status = 'cancelled'
          action.eligibleAfter = null
          action.updatedAt = now
          action.error = pre.reason ?? 'precondition_failed'
          action.events.push({
            at: now,
            type: 'cancelled_precondition_failed',
            attester: 'system',
            detail: pre.reason,
          })
          await this.store.saveAction(action)
          return { action }
        }
      }

      // 6. Persist 'executing' BEFORE calling downstream adapter (crash-safe claim).
      if (trigger.mode === 'approval') {
        action.approvedBy = trigger.actor
        action.approvedAt = now
        action.events.push({
          at: now,
          type: 'approved',
          attester: 'human',
          actor: trigger.actor,
        })
      } else if (trigger.mode === 'timer') {
        action.events.push({
          at: now,
          type: 'wait_window_elapsed',
          attester: 'system',
        })
      }

      action.status = 'executing'
      action.eligibleAfter = null
      action.updatedAt = now
      action.events.push({ at: now, type: 'claimed', attester: 'system' })
      await this.store.saveAction(action)

      this.activeExecutions.add(action.id)
      let execResult: unknown
      try {
        execResult = await adapter.execute(action)
      } catch (err) {
        const endNow = this.clock.now()
        const isUncertain =
          typeof err === 'object' && err !== null && (err as { uncertain?: boolean }).uncertain === true
        const message = err instanceof Error ? err.message : String(err)
        action.status = isUncertain ? 'unknown_outcome' : 'failed'
        action.error = message
        action.updatedAt = endNow
        action.events.push({
          at: endNow,
          type: isUncertain ? 'execution_uncertain' : 'execution_failed',
          attester: 'system',
          detail: message,
        })
        await this.store.saveAction(action)
        if (!isUncertain && trigger.mode !== 'approval') {
          await this.demoteEnvelope(envelope, 'system', `execution failed: ${message}`, endNow)
        }
        return { action }
      } finally {
        this.activeExecutions.delete(action.id)
      }

      const doneNow = this.clock.now()
      action.result = execResult
      action.events.push({ at: doneNow, type: 'executed', attester: 'system' })

      // 7. Optional independent verification.
      if (adapter.verify) {
        try {
          const verifyResult = await adapter.verify(action, execResult)
          action.verification = verifyResult
          action.events.push({
            at: this.clock.now(),
            type: `verification_${verifyResult.status}`,
            attester: verifyResult.attester ?? 'verifier',
            detail: verifyResult.detail,
          })
          if (verifyResult.status === 'failed') {
            action.status = 'failed'
            action.error = verifyResult.detail ?? 'verification_failed'
            action.updatedAt = this.clock.now()
            await this.store.saveAction(action)
            await this.demoteEnvelope(
              envelope,
              'verifier',
              verifyResult.detail ?? 'verification_failed',
              this.clock.now(),
            )
            return { action }
          }
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err)
          action.status = 'failed'
          action.error = `verification_error: ${message}`
          action.verification = { status: 'failed', detail: message }
          action.updatedAt = this.clock.now()
          action.events.push({
            at: this.clock.now(),
            type: 'verification_failed',
            attester: 'verifier',
            detail: message,
          })
          await this.store.saveAction(action)
          await this.demoteEnvelope(envelope, 'verifier', `verification error: ${message}`, this.clock.now())
          return { action }
        }
      }

      action.status = 'completed'
      action.error = null
      action.updatedAt = this.clock.now()
      await this.store.saveAction(action)

      // 8. Feed verified / approved outcome into Progressive Trust state.
      const freshEnv = await this.store.getEnvelope(envelope.id)
      if (freshEnv) {
        await this.recordQualifyingSuccess(freshEnv, liveRule, action, this.clock.now(), grant)
      }
      return { action }
    })
  }

  private async recordQualifyingSuccess(
    envelope: TrustEnvelope,
    rule: CapabilityRule,
    action: Action,
    now: number,
    grant?: Grant,
  ): Promise<void> {
    if (envelope.state === 'blocked') return
    // Check verification requirement.
    const verified = action.verification?.status === 'verified'
    if (rule.verifyRequired && !verified) return

    // If suspended from version drift: 1 clean human-approved run unlocks restore candidate.
    if (envelope.state === 'suspended') {
      if (action.approvedBy && envelope.suspendedFromRung) {
        envelope.restoreCandidate = {
          targetRung: envelope.suspendedFromRung,
          newVersion: action.spec.caller.agentVersion,
          verifiedActionId: action.id,
          createdAt: now,
        }
        envelope.updatedAt = now
        envelope.events.push({
          at: now,
          type: 'restore_ready',
          detail: `ready to restore ${envelope.suspendedFromRung}`,
        })
        await this.store.saveEnvelope(envelope)
      }
      return
    }

    // Only actions that match the envelope's current rung (e.g., approved ask_first, unvetoed wait_then_act,
    // or verified act_and_report) count toward promotion to the next rung.
    const next = nextRungOnLadder(rule, envelope.currentRung, grant?.ceilingRung)
    if (!next) return

    if (envelope.currentRung === 'ask_first' && !action.approvedBy) return

    // Distinct-incident deduplication.
    if (envelope.qualifyingKeys.includes(action.spec.dedupKey)) return

    envelope.qualifyingKeys.push(action.spec.dedupKey)
    envelope.qualifyingActionIds.push(action.id)
    envelope.cleanStreak = envelope.qualifyingKeys.length
    if (action.spec.caller.agentVersion) {
      envelope.qualifiedVersion = action.spec.caller.agentVersion
    }

    const threshold = rule.promoteAfter ?? this.defaultPromoteAfter
    if (envelope.cleanStreak >= threshold && !envelope.promotionCandidate) {
      envelope.promotionCandidate = {
        nextRung: next,
        qualifyingCount: envelope.cleanStreak,
        actionIds: [...envelope.qualifyingActionIds],
        createdAt: now,
      }
      envelope.events.push({
        at: now,
        type: 'promotion_ready',
        fromRung: envelope.currentRung,
        toRung: next,
        detail: `${envelope.cleanStreak} distinct verified actions`,
      })
      await this.notify({
        type: 'promotion_ready',
        tenant: envelope.tenant,
        envelopeId: envelope.id,
        summary: `${envelope.actor} ready to graduate ${envelope.ruleId}: ${envelope.currentRung} -> ${next}`,
      })
    }

    envelope.updatedAt = now
    await this.store.saveEnvelope(envelope)
  }
}
