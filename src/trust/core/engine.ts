import {
  computeEffectiveRung,
  matchRule,
  minRung,
  nextRungOnLadder,
  normalizeRung,
  rungIndex,
  validateGrant,
} from './policy.ts'
import { MemoryStore } from './store.ts'
import {
  AUTOMATIC_APPROVAL_SOURCES,
  DEFAULT_ACCEPT_MOST_MIN_SPAN_MS,
  DEFAULT_ACCEPT_MOST_PROMOTE_AFTER,
  DEFAULT_FAMILIARITY_EXAMPLES,
  DEFAULT_WAIT_WINDOW_MS,
  RUNG_ORDER,
  TERMINAL_STATUSES,
  type Action,
  type ActionAdapter,
  type ActionEvent,
  type ActionStatus,
  type ApprovalSource,
  type ApproveOptions,
  type Caller,
  type CancelResult,
  type CapabilityRule,
  type Clock,
  type DecisionBasis,
  type DispatchResult,
  type Grant,
  type Notification,
  type Notifier,
  type PreparedAction,
  type PromotionCandidate,
  type ProposeResult,
  type ReconcileInput,
  type ReportSignal,
  type Rung,
  type SetTrustLevelInput,
  type ShouldHaveAskedResult,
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
  defaultAcceptMostPromoteAfter?: number
  defaultAcceptMostMinSpanMs?: number
  defaultFamiliarityThreshold?: number
  defaultWaitWindowMs?: number
  defaultExpiresAfterMs?: number
}

export interface LearnedPatternSummary {
  patternKey: string
  patternFields?: Record<string, unknown>
  examples: string[]
  count: number
  needed: number
  familiar: boolean
  corrected: boolean
}

const EARNED_BY: Partial<Record<Rung, ApprovalSource>> = {
  always_ask: 'human',
  wait_then_act: 'wait_then_act',
  accept_most: 'accept_most',
}

const SUGGESTION_REASONS: Record<Exclude<Rung, 'autonomous'>, readonly string[]> = {
  always_ask: [
    "you approved this agent's changes, and they ran as intended",
    'none was rejected, stopped, or blocked',
  ],
  wait_then_act: [
    "this agent's changes ran as intended",
    'none was stopped or should have asked you',
  ],
  accept_most: [
    "this agent's changes ran as intended for more than a day",
    'none was stopped or should have asked you',
  ],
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
  if (
    status === 'cancelled' ||
    status === 'denied' ||
    status === 'rejected' ||
    status === 'vetoed' ||
    status === 'expired'
  ) {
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
  private readonly defaultAcceptMostPromoteAfter: number
  private readonly defaultAcceptMostMinSpanMs: number
  private readonly defaultFamiliarityThreshold: number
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
    this.defaultAcceptMostPromoteAfter =
      options.defaultAcceptMostPromoteAfter ?? DEFAULT_ACCEPT_MOST_PROMOTE_AFTER
    this.defaultAcceptMostMinSpanMs =
      options.defaultAcceptMostMinSpanMs ?? DEFAULT_ACCEPT_MOST_MIN_SPAN_MS
    this.defaultFamiliarityThreshold =
      options.defaultFamiliarityThreshold ?? DEFAULT_FAMILIARITY_EXAMPLES
    this.defaultWaitWindowMs = options.defaultWaitWindowMs ?? DEFAULT_WAIT_WINDOW_MS
    this.defaultExpiresAfterMs = options.defaultExpiresAfterMs ?? 72 * 60 * 60_000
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
    defaultRung?: Rung
    waitWindowMs?: number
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
      defaultRung: input.defaultRung,
      waitWindowMs: input.waitWindowMs,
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
        if (grant.ceilingRung === 'always_ask' && fresh.supervisionRung === 'wait_then_act') {
          fresh.supervisionRung = 'always_ask'
          fresh.eligibleAfter = null
          fresh.updatedAt = now
          fresh.decisionBasis = {
            ...(fresh.decisionBasis ?? { outcome: 'ask', kind: 'ask' }),
            outcome: 'ask',
            kind: 'ask',
            reason: 'always_ask',
            withdrawnReason: reason,
          }
          fresh.events.push({
            at: now,
            type: 'converted_to_always_ask',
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
            env.revision += 1
            env.recordStartedAt = now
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
    const ruleCeiling = rule.ceilingRung ?? rule.startRung ?? 'autonomous'
    const grantCap = grant?.ceilingRung && grant.ceilingRung !== 'forbid' ? grant.ceilingRung : undefined
    const ceiling = grantCap ? minRung(ruleCeiling, grantCap) : ruleCeiling
    const desiredStart = grant?.defaultRung ?? rule.startRung ?? 'always_ask'
    const start = minRung(desiredStart, ceiling)
    const waitWindowMs = grant?.waitWindowMs ?? rule.waitWindowMs ?? this.defaultWaitWindowMs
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
      waitWindowMs,
      revision: 0,
      recordStartedAt: now,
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
      events: [{ at: now, type: 'created', toRung: start, toWindowMs: waitWindowMs }],
    }
    await this.store.saveEnvelope(created)
    return created
  }

  private computeLiveSuggestion(
    envelope: TrustEnvelope,
    rule: CapabilityRule | undefined,
    grant: Grant | undefined,
    now: number,
  ): PromotionCandidate | null {
    if (!rule || rule.effect === 'forbid' || envelope.state !== 'active') return null
    if (envelope.currentRung === 'autonomous') return null
    const next = nextRungOnLadder(rule, envelope.currentRung, grant?.ceilingRung)
    if (!next) return null
    const threshold =
      envelope.currentRung === 'accept_most'
        ? (rule.acceptMostPromoteAfter ?? this.defaultAcceptMostPromoteAfter)
        : (rule.promoteAfter ?? this.defaultPromoteAfter)
    if (envelope.cleanStreak < threshold) return null
    if (envelope.currentRung === 'accept_most') {
      const minSpan = rule.acceptMostMinSpanMs ?? this.defaultAcceptMostMinSpanMs
      if (now - envelope.recordStartedAt < minSpan) return null
    }
    return {
      nextRung: next,
      qualifyingCount: envelope.cleanStreak,
      actionIds: [...envelope.qualifyingActionIds],
      reasons: [...SUGGESTION_REASONS[envelope.currentRung]],
      createdAt: envelope.promotionCandidate?.createdAt ?? now,
    }
  }

  private async hydrateLiveEnvelope(envelope: TrustEnvelope): Promise<TrustEnvelope> {
    const rule = this.rules.find((r) => r.id === envelope.ruleId)
    const grant = envelope.grantId ? await this.store.getGrant(envelope.grantId) : undefined
    const suggestion = this.computeLiveSuggestion(envelope, rule, grant, this.clock.now())
    return { ...envelope, promotionCandidate: suggestion }
  }

  async getEnvelope(id: string): Promise<TrustEnvelope | undefined> {
    const env = await this.store.getEnvelope(id)
    return env ? this.hydrateLiveEnvelope(env) : undefined
  }

  async listEnvelopes(tenant?: string): Promise<TrustEnvelope[]> {
    const list = await this.store.listEnvelopes(tenant)
    return Promise.all(list.map((env) => this.hydrateLiveEnvelope(env)))
  }

  async ensureEnvelope(
    caller: Caller,
    ruleId: string,
    scopeKey?: string | null,
    initial?: { rung?: Rung; waitWindowMs?: number },
  ): Promise<TrustEnvelope> {
    const rule = this.rules.find((r) => r.id === ruleId)
    if (!rule) throw new Error(`Rule not found: ${ruleId}`)
    const grant = caller.grantId ? await this.store.getGrant(caller.grantId) : undefined
    const effectiveGrant =
      initial && (initial.rung || initial.waitWindowMs)
        ? {
            ...(grant ?? {
              grantId: caller.grantId ?? caller.actor,
              token: '',
              tenant: caller.tenant,
              actor: caller.actor,
              createdAt: this.clock.now(),
            }),
            defaultRung: initial.rung ?? grant?.defaultRung,
            waitWindowMs: initial.waitWindowMs ?? grant?.waitWindowMs,
          }
        : grant
    const env = await this.getOrCreateEnvelope(caller, rule, scopeKey, effectiveGrant)
    return this.hydrateLiveEnvelope(env)
  }

  async getLearnedPatterns(envelopeId: string): Promise<LearnedPatternSummary[]> {
    const env = await this.store.getEnvelope(envelopeId)
    if (!env) return []
    const rule = this.rules.find((r) => r.id === env.ruleId)
    const needed = rule?.familiarityThreshold ?? this.defaultFamiliarityThreshold
    const verifyRequired = Boolean(rule?.verifyRequired)
    const actions = (await this.store.listActions({ envelopeId })).sort(
      (a, b) => a.createdAt - b.createdAt || a.id.localeCompare(b.id),
    )

    const byPattern = new Map<
      string,
      {
        fields?: Record<string, unknown>
        dedupKeys: Set<string>
        examples: string[]
        corrected: boolean
      }
    >()

    const latestObjectionByPattern = new Map<string, number>()
    for (const a of actions) {
      if (
        a.status === 'rejected' ||
        a.status === 'vetoed' ||
        a.status === 'failed' ||
        a.objectedAt != null ||
        a.shouldHaveAsked != null
      ) {
        const pk = a.spec.patternKey || a.spec.ruleId
        const at = a.objectedAt ?? a.updatedAt
        const prev = latestObjectionByPattern.get(pk)
        if (prev === undefined || at > prev) latestObjectionByPattern.set(pk, at)
      }
    }

    for (const a of actions) {
      const pk = a.spec.patternKey || a.spec.ruleId
      let entry = byPattern.get(pk)
      if (!entry) {
        entry = { fields: a.spec.patternFields, dedupKeys: new Set(), examples: [], corrected: false }
        byPattern.set(pk, entry)
      } else if (a.spec.patternFields) {
        entry.fields = a.spec.patternFields
      }

      if (
        a.status === 'rejected' ||
        a.status === 'vetoed' ||
        a.status === 'failed' ||
        a.objectedAt != null ||
        a.shouldHaveAsked != null
      ) {
        entry.dedupKeys.clear()
        entry.examples = []
        entry.corrected = true
        continue
      }

      const latestObj = latestObjectionByPattern.get(pk)
      if (latestObj !== undefined && a.createdAt < latestObj) {
        entry.corrected = true
        continue
      }

      const verifiedOk = !verifyRequired || a.verification?.status === 'verified'
      if (
        a.status === 'completed' &&
        verifiedOk &&
        (a.approvalSource === 'human' || a.approvalSource === 'wait_then_act')
      ) {
        if (!entry.dedupKeys.has(a.spec.dedupKey)) {
          entry.dedupKeys.add(a.spec.dedupKey)
          entry.examples.push(a.id)
        }
      }
    }

    return [...byPattern.entries()].map(([patternKey, entry]) => ({
      patternKey,
      patternFields: entry.fields,
      examples: entry.examples,
      count: entry.examples.length,
      needed,
      familiar: entry.examples.length >= needed,
      corrected: entry.corrected && entry.examples.length < needed,
    }))
  }

  private async evaluateFamiliarity(
    envelope: TrustEnvelope,
    rule: CapabilityRule,
    patternKey: string,
  ): Promise<{ examples: string[]; corrected: boolean; needed: number }> {
    const needed = rule.familiarityThreshold ?? this.defaultFamiliarityThreshold
    const verifyRequired = Boolean(rule.verifyRequired)
    const actions = (await this.store.listActions({ envelopeId: envelope.id }))
      .filter((a) => (a.spec.patternKey || a.spec.ruleId) === patternKey)
      .sort((a, b) => a.createdAt - b.createdAt || a.id.localeCompare(b.id))

    let latestObjectionAt: number | null = null
    for (const a of actions) {
      if (
        a.status === 'rejected' ||
        a.status === 'vetoed' ||
        a.status === 'failed' ||
        a.objectedAt != null ||
        a.shouldHaveAsked != null
      ) {
        const at = a.objectedAt ?? a.updatedAt
        if (latestObjectionAt === null || at > latestObjectionAt) latestObjectionAt = at
      }
    }

    const dedupKeys = new Set<string>()
    let examples: string[] = []
    let corrected = false

    for (const a of actions) {
      if (
        a.status === 'rejected' ||
        a.status === 'vetoed' ||
        a.status === 'failed' ||
        a.objectedAt != null ||
        a.shouldHaveAsked != null
      ) {
        dedupKeys.clear()
        examples = []
        corrected = true
        continue
      }
      if (latestObjectionAt !== null && a.createdAt < latestObjectionAt) {
        corrected = true
        continue
      }
      const verifiedOk = !verifyRequired || a.verification?.status === 'verified'
      if (
        a.status === 'completed' &&
        verifiedOk &&
        (a.approvalSource === 'human' || a.approvalSource === 'wait_then_act')
      ) {
        if (!dedupKeys.has(a.spec.dedupKey)) {
          dedupKeys.add(a.spec.dedupKey)
          examples.push(a.id)
        }
      }
    }

    return { examples, corrected, needed }
  }

  private resetRungRecord(envelope: TrustEnvelope, now: number): void {
    envelope.recordStartedAt = now
    envelope.cleanStreak = 0
    envelope.qualifyingKeys = []
    envelope.qualifyingActionIds = []
    envelope.promotionCandidate = null
  }

  private async suspendEnvelopeForDrift(
    envelope: TrustEnvelope,
    newVersion: string,
    now: number,
  ): Promise<void> {
    if (envelope.state === 'suspended') return
    if (envelope.currentRung === 'always_ask') {
      this.resetRungRecord(envelope, now)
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
      toRung: 'always_ask',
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
    targetRung: Rung = 'always_ask',
    source?: string,
    relatedActionId?: string,
  ): Promise<void> {
    const prev = envelope.currentRung
    envelope.state = 'active'
    envelope.currentRung = targetRung
    envelope.revision += 1
    envelope.suspendedFromRung = null
    envelope.suspendedReason = null
    envelope.restoreCandidate = null
    this.resetRungRecord(envelope, now)
    envelope.updatedAt = now
    envelope.events.push({
      at: now,
      type: source === 'should_have_asked' ? 'should_have_asked' : 'demoted',
      actor,
      source,
      fromRung: prev,
      toRung: targetRung,
      fromWindowMs: envelope.waitWindowMs,
      toWindowMs: envelope.waitWindowMs,
      detail: reason,
      relatedActionId,
    })
    await this.store.saveEnvelope(envelope)
    if (rungIndex(targetRung) < rungIndex('wait_then_act')) {
      await this.convertInFlightWaitActions(envelope.id, now, `step_down: ${reason}`)
    }
    await this.notify({
      type: 'step_down',
      tenant: envelope.tenant,
      envelopeId: envelope.id,
      summary: `${envelope.actor} moved down to ${targetRung} on ${envelope.ruleId}: ${reason}`,
    })
  }

  private async recordObjection(
    envelope: TrustEnvelope,
    actor: string,
    reason: string,
    now: number,
  ): Promise<void> {
    this.resetRungRecord(envelope, now)
    envelope.updatedAt = now
    envelope.events.push({
      at: now,
      type: 'record_reset',
      actor,
      detail: reason,
    })
    await this.store.saveEnvelope(envelope)
  }

  private async convertInFlightWaitActions(envelopeId: string, now: number, reason: string): Promise<void> {
    const held = await this.store.listActions({ envelopeId, status: 'held' })
    for (const action of held) {
      if (action.supervisionRung !== 'wait_then_act') continue
      await this.serializeAction(action.id, async () => {
        const fresh = await this.store.getAction(action.id)
        if (!fresh || fresh.status !== 'held' || fresh.supervisionRung !== 'wait_then_act') return
        fresh.supervisionRung = 'always_ask'
        fresh.eligibleAfter = null
        fresh.updatedAt = now
        fresh.decisionBasis = {
          ...(fresh.decisionBasis ?? { outcome: 'ask', kind: 'ask' }),
          outcome: 'ask',
          kind: 'ask',
          reason: 'always_ask',
          withdrawnReason: reason,
        }
        fresh.events.push({
          at: now,
          type: 'converted_to_always_ask',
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
    await this.demoteEnvelope(envelope, actor, reason, this.clock.now(), 'always_ask', 'manual_step_down')
    return (await this.getEnvelope(envelopeId))!
  }

  async blockEnvelope(envelopeId: string, actor: string, reason = 'blocked_by_operator'): Promise<TrustEnvelope> {
    const envelope = await this.store.getEnvelope(envelopeId)
    if (!envelope) throw new Error(`Unknown envelope: ${envelopeId}`)
    const now = this.clock.now()
    const prev = envelope.currentRung
    envelope.state = 'blocked'
    envelope.currentRung = 'always_ask'
    envelope.revision += 1
    envelope.suspendedFromRung = null
    envelope.suspendedReason = reason
    envelope.restoreCandidate = null
    this.resetRungRecord(envelope, now)
    envelope.updatedAt = now
    envelope.events.push({
      at: now,
      type: 'blocked',
      actor,
      fromRung: prev,
      toRung: 'always_ask',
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
    return (await this.getEnvelope(envelopeId))!
  }

  async unblockEnvelope(envelopeId: string, actor: string, reason = 'unblocked_by_operator'): Promise<TrustEnvelope> {
    const envelope = await this.store.getEnvelope(envelopeId)
    if (!envelope) throw new Error(`Unknown envelope: ${envelopeId}`)
    const now = this.clock.now()
    envelope.state = 'active'
    envelope.currentRung = 'always_ask'
    envelope.revision += 1
    envelope.suspendedFromRung = null
    envelope.suspendedReason = null
    envelope.restoreCandidate = null
    this.resetRungRecord(envelope, now)
    envelope.updatedAt = now
    envelope.events.push({
      at: now,
      type: 'unblocked',
      actor,
      toRung: 'always_ask',
      detail: reason,
    })
    await this.store.saveEnvelope(envelope)
    return (await this.getEnvelope(envelopeId))!
  }

  async setTrustLevel(envelopeId: string, input: SetTrustLevelInput): Promise<TrustEnvelope> {
    const envelope = await this.store.getEnvelope(envelopeId)
    if (!envelope) throw new Error(`Unknown envelope: ${envelopeId}`)
    const rule = this.rules.find((r) => r.id === envelope.ruleId)
    if (!rule) throw new Error(`Rule not found: ${envelope.ruleId}`)
    if (rule.effect === 'forbid') throw new Error(`Rule ${rule.id} is forbidden`)
    const grant = envelope.grantId ? await this.store.getGrant(envelope.grantId) : undefined
    if (grant?.ceilingRung === 'forbid') throw new Error(`Grant ceiling forbids ${rule.id}`)

    const nextRung = normalizeRung(input.rung)
    const ruleCeiling = rule.ceilingRung ?? rule.startRung ?? 'autonomous'
    const ceiling = grant?.ceilingRung ? minRung(ruleCeiling, grant.ceilingRung) : ruleCeiling
    if (rungIndex(nextRung) > rungIndex(ceiling)) {
      throw new Error(`Requested rung ${nextRung} exceeds ceiling ${ceiling}`)
    }

    const nextWindowMs =
      input.waitWindowMs !== undefined && input.waitWindowMs > 0
        ? input.waitWindowMs
        : envelope.waitWindowMs

    if (
      input.expectedRevision !== undefined &&
      input.expectedRevision !== envelope.revision
    ) {
      throw new Error('revision_conflict')
    }

    const modeChanged = nextRung !== envelope.currentRung || envelope.state !== 'active'
    const windowChanged = nextWindowMs !== envelope.waitWindowMs
    if (!modeChanged && !windowChanged) {
      return (await this.getEnvelope(envelopeId))!
    }

    const now = this.clock.now()
    const prevRung = envelope.currentRung
    const prevWindowMs = envelope.waitWindowMs
    const lowered = rungIndex(nextRung) < rungIndex(prevRung)

    envelope.state = 'active'
    envelope.currentRung = nextRung
    envelope.waitWindowMs = nextWindowMs
    envelope.revision += 1
    envelope.suspendedFromRung = null
    envelope.suspendedReason = null
    envelope.restoreCandidate = null
    if (modeChanged) {
      this.resetRungRecord(envelope, now)
    }
    envelope.updatedAt = now
    envelope.events.push({
      at: now,
      type: modeChanged ? 'trust_level_changed' : 'wait_window_changed',
      actor: input.actor,
      source: input.source ?? 'settings_review',
      fromRung: prevRung,
      toRung: nextRung,
      fromWindowMs: prevWindowMs,
      toWindowMs: nextWindowMs,
      detail: input.reason,
      relatedActionId: input.relatedActionId,
    })
    await this.store.saveEnvelope(envelope)
    if (lowered && rungIndex(nextRung) < rungIndex('wait_then_act')) {
      await this.convertInFlightWaitActions(
        envelope.id,
        now,
        input.reason || 'trust_lowered_to_always_ask',
      )
    }
    return (await this.getEnvelope(envelopeId))!
  }

  async setRung(
    envelopeId: string,
    rung: Rung,
    actor: string,
    reason = 'manual_set_rung',
    waitWindowMs?: number,
  ): Promise<TrustEnvelope> {
    return this.setTrustLevel(envelopeId, { rung, waitWindowMs, actor, reason })
  }

  async confirmStepUp(envelopeId: string, approver: string): Promise<TrustEnvelope> {
    const rawEnvelope = await this.store.getEnvelope(envelopeId)
    if (!rawEnvelope) throw new Error(`Unknown envelope: ${envelopeId}`)
    if (rawEnvelope.state === 'blocked') {
      throw new Error(`Envelope ${envelopeId} is blocked`)
    }
    const rule = this.rules.find((r) => r.id === rawEnvelope.ruleId)
    if (!rule || rule.effect === 'forbid') {
      throw new Error(`Rule ${rawEnvelope.ruleId} is forbidden or missing`)
    }
    const grant = rawEnvelope.grantId ? await this.store.getGrant(rawEnvelope.grantId) : undefined
    if (grant?.ceilingRung === 'forbid') {
      throw new Error(`Grant ceiling forbids stepping up ${rawEnvelope.ruleId}`)
    }
    const now = this.clock.now()
    const ruleCeiling = rule.ceilingRung ?? rule.startRung ?? 'autonomous'
    const ceiling = grant?.ceilingRung ? minRung(ruleCeiling, grant.ceilingRung) : ruleCeiling

    if (rawEnvelope.state === 'suspended') {
      if (!rawEnvelope.restoreCandidate) {
        throw new Error(`Envelope ${envelopeId} is suspended and has no verified restore run yet`)
      }
      const target = minRung(ceiling, rawEnvelope.restoreCandidate.targetRung)
      const prev = rawEnvelope.currentRung
      rawEnvelope.state = 'active'
      rawEnvelope.currentRung = target
      rawEnvelope.revision += 1
      rawEnvelope.recordStartedAt = now
      rawEnvelope.suspendedFromRung = null
      rawEnvelope.suspendedReason = null
      if (rawEnvelope.restoreCandidate.newVersion) {
        rawEnvelope.qualifiedVersion = rawEnvelope.restoreCandidate.newVersion
      }
      rawEnvelope.restoreCandidate = null
      rawEnvelope.updatedAt = now
      rawEnvelope.events.push({
        at: now,
        type: 'restored',
        actor: approver,
        fromRung: prev,
        toRung: target,
        detail: `restored after clean verified run on version ${rawEnvelope.qualifiedVersion ?? 'unknown'}`,
      })
      await this.store.saveEnvelope(rawEnvelope)
      return (await this.getEnvelope(envelopeId))!
    }

    const suggestion = this.computeLiveSuggestion(rawEnvelope, rule, grant, now)
    if (!suggestion) {
      throw new Error(`Envelope ${envelopeId} is not ready for promotion`)
    }
    const target = minRung(ceiling, suggestion.nextRung)
    if (rungIndex(target) <= rungIndex(rawEnvelope.currentRung)) {
      rawEnvelope.promotionCandidate = null
      rawEnvelope.updatedAt = now
      await this.store.saveEnvelope(rawEnvelope)
      throw new Error(
        `Policy ceiling ${ceiling} does not allow stepping up from ${rawEnvelope.currentRung}`,
      )
    }
    const prev = rawEnvelope.currentRung
    rawEnvelope.currentRung = target
    rawEnvelope.revision += 1
    this.resetRungRecord(rawEnvelope, now)
    rawEnvelope.updatedAt = now
    rawEnvelope.events.push({
      at: now,
      type: 'promoted',
      actor: approver,
      source: 'suggestion',
      fromRung: prev,
      toRung: target,
      fromWindowMs: rawEnvelope.waitWindowMs,
      toWindowMs: rawEnvelope.waitWindowMs,
    })
    await this.store.saveEnvelope(rawEnvelope)
    return (await this.getEnvelope(envelopeId))!
  }

  // --- Actions: Propose, Approve, Release Now, Stop/Veto, Reject, Should Have Asked, Tick, Report, Reconcile ---

  async propose(caller: Caller, tool: string, args: Record<string, unknown>): Promise<ProposeResult> {
    const now = this.clock.now()

    let grant: Grant | undefined
    if (caller.grantId) {
      grant = await this.store.getGrant(caller.grantId)
      const check = validateGrant(grant, now, tool, undefined, caller.tenant)
      if (!check.ok) {
        const denied = await this.createDeniedAction(caller, tool, args, 'grant_check', check.reason, now)
        return { outcome: 'denied', action: denied, reason: check.reason }
      }
    }

    const adapter = this.adapters.get(tool)
    if (!adapter) {
      const denied = await this.createDeniedAction(
        caller,
        tool,
        args,
        'unknown_tool',
        `Unknown tool: ${tool}`,
        now,
      )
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

    const rule = matchRule(this.rules, tool, prepared.facts, caller, this.defaultRule)
    const scopeKey = rule.scopeKey ? (rule.scopeKey(prepared.facts, caller) ?? null) : null
    const patternKey = prepared.patternKey ?? scopeKey ?? rule.id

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
      patternKey,
      ...(prepared.patternFields ? { patternFields: prepared.patternFields } : {}),
      ...(prepared.proposalKey ? { proposalKey: prepared.proposalKey } : {}),
      idempotencyKey,
      dedupKey,
      ruleId: rule.id,
      ...(scopeKey ? { scopeKey } : {}),
      caller,
    }
    const digest = await sha256Hex(JSON.stringify(canonicalize(specBase)))
    const expiresAt = now + (rule.expiresAfterMs ?? this.defaultExpiresAfterMs)

    // Determine exact admission decision based on the 4-step ladder.
    let supervisionRung: Rung = effective
    let eligibleAfter: number | null = null
    let basis: DecisionBasis
    let immediateSource: ApprovalSource | null = null

    if (effective === 'autonomous') {
      basis = { outcome: 'approve', kind: 'mode', patternKey }
      immediateSource = 'autonomous'
    } else if (effective === 'accept_most') {
      const fam = await this.evaluateFamiliarity(envelope, rule, patternKey)
      if (fam.examples.length >= fam.needed) {
        basis = {
          outcome: 'approve',
          kind: 'learned',
          patternKey,
          examples: fam.examples.slice(-fam.needed),
          needed: fam.needed,
        }
        immediateSource = 'accept_most'
      } else {
        supervisionRung = 'always_ask'
        basis = {
          outcome: 'ask',
          kind: 'ask',
          reason: fam.corrected ? 'corrected' : 'unfamiliar',
          patternKey,
          examples: fam.examples,
          needed: fam.needed,
        }
      }
    } else if (effective === 'wait_then_act') {
      const waitMs = envelope.waitWindowMs ?? rule.waitWindowMs ?? this.defaultWaitWindowMs
      const expiryMargin = Math.min(60_000, waitMs)
      if (expiresAt <= now + waitMs + expiryMargin) {
        supervisionRung = 'always_ask'
        basis = {
          outcome: 'ask',
          kind: 'ask',
          reason: 'review_expires',
          patternKey,
          windowMs: waitMs,
        }
      } else {
        supervisionRung = 'wait_then_act'
        eligibleAfter = now + waitMs
        basis = {
          outcome: 'queue',
          kind: 'mode',
          patternKey,
          windowMs: waitMs,
        }
      }
    } else {
      supervisionRung = 'always_ask'
      basis = {
        outcome: 'ask',
        kind: 'ask',
        reason: envelope.state === 'suspended' ? 'suspended' : 'always_ask',
        patternKey,
      }
    }

    const events: ActionEvent[] = [
      {
        at: now,
        type: 'proposed',
        attester: 'system',
        actor: caller.actor,
        detail: `${rule.id} -> ${effective} (${basis.outcome})`,
      },
    ]

    const action: Action = {
      id: actionId,
      tenant: caller.tenant,
      envelopeId: envelope.id,
      spec: { ...specBase, digest },
      status: 'held',
      supervisionRung,
      createdAt: now,
      updatedAt: now,
      eligibleAfter,
      expiresAt,
      approvedBy: null,
      approvedAt: null,
      approvalSource: null,
      releasedBy: null,
      releasedAt: null,
      decisionBasis: basis,
      shouldHaveAsked: null,
      objectedAt: null,
      result: undefined,
      error: null,
      verification: null,
      events,
    }

    if (!immediateSource) {
      action.events.push({
        at: now,
        type: supervisionRung === 'wait_then_act' ? 'held_wait_then_act' : 'held_always_ask',
        attester: 'system',
        detail: prepared.summary,
      })
      await this.store.saveAction(action)
      await this.notify({
        type: supervisionRung === 'wait_then_act' ? 'wait_then_act' : 'held',
        tenant: action.tenant,
        actionId: action.id,
        envelopeId: envelope.id,
        summary: prepared.summary,
      })
      return { outcome: 'held', action, reason: `Requires ${supervisionRung}` }
    }

    await this.store.saveAction(action)
    const dispatched = await this.dispatch(action.id, {
      mode: 'immediate',
      approvalSource: immediateSource,
    })
    const final = dispatched.action
    if (immediateSource === 'accept_most') {
      await this.notify({
        type: 'receipt',
        tenant: final.tenant,
        actionId: final.id,
        envelopeId: envelope.id,
        summary: `${prepared.summary} -> ${final.status}`,
      })
    }
    return {
      outcome: mapStatusToOutcome(final.status),
      action: final,
      reason: final.error ?? undefined,
    }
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
      if (
        a.spec.caller.actor === actor &&
        a.spec.proposalKey === proposalKey &&
        a.status !== 'denied'
      ) {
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
    const patternKey = prepared?.patternKey ?? scopeKey ?? ruleId
    const specBase = {
      tool,
      args,
      payload: prepared?.payload ?? args,
      facts: prepared?.facts ?? {},
      summary: prepared?.summary ?? `${tool} (denied)`,
      preconditions: prepared?.preconditions,
      patternKey,
      ...(prepared?.patternFields ? { patternFields: prepared.patternFields } : {}),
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
      approvalSource: null,
      releasedBy: null,
      releasedAt: null,
      decisionBasis: null,
      shouldHaveAsked: null,
      objectedAt: null,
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

  // Exact-digest human release of a queued wait_then_act action: runs immediately and counts as
  // wait_then_act evidence (matching sycamore-labs/ikatkov-progressive-trust).
  async releaseNow(
    actionId: string,
    approver: string,
    options?: ApproveOptions,
  ): Promise<DispatchResult> {
    return this.dispatch(actionId, {
      mode: 'release',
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
      if (
        a.supervisionRung === 'wait_then_act' &&
        a.eligibleAfter !== undefined &&
        a.eligibleAfter !== null
      ) {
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
      action.objectedAt = now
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
      if (envelope) await this.recordObjection(envelope, reviewer, `action rejected: ${reason}`, now)
      return action
    })
  }

  // Stop a queued wait_then_act item before it runs: cancels delivery, restarts the rung record,
  // and resets learned familiarity for this pattern (keeps current rung unless operator lowers it).
  async stop(actionId: string, reviewer: string, reason = 'stopped'): Promise<Action> {
    return this.serializeAction(actionId, async () => {
      const action = await this.recoverIfOrphaned(await this.store.getAction(actionId))
      if (!action) throw new Error(`Unknown action: ${actionId}`)
      if (action.status === 'executing' || action.status === 'unknown_outcome') {
        throw new Error('too_late')
      }
      if (action.status !== 'held') return action
      const now = this.clock.now()
      action.status = 'vetoed'
      action.eligibleAfter = null
      action.objectedAt = now
      action.updatedAt = now
      action.error = reason
      action.events.push({
        at: now,
        type: 'stopped',
        attester: 'human',
        actor: reviewer,
        detail: reason,
      })
      await this.store.saveAction(action)
      const envelope = await this.store.getEnvelope(action.envelopeId)
      if (envelope) await this.recordObjection(envelope, reviewer, `queued action stopped: ${reason}`, now)
      return action
    })
  }

  // Backwards-compatible alias for stop().
  async veto(actionId: string, reviewer: string, reason = 'stopped'): Promise<Action> {
    return this.stop(actionId, reviewer, reason)
  }

  // "Should have asked me" on a completed automatically-approved action: idempotent per action,
  // restarts record + resets pattern familiarity, and moves envelope one rung below its approver
  // if the envelope is currently at or above that rung.
  async shouldHaveAsked(
    actionId: string,
    actor: string,
    reason?: string,
  ): Promise<ShouldHaveAskedResult> {
    return this.serializeAction(actionId, async () => {
      const action = await this.recoverIfOrphaned(await this.store.getAction(actionId))
      if (!action) throw new Error(`Unknown action: ${actionId}`)
      const envelope = await this.store.getEnvelope(action.envelopeId)
      if (!envelope) throw new Error(`Unknown envelope: ${action.envelopeId}`)

      if (action.shouldHaveAsked) {
        return {
          action,
          envelope: await this.hydrateLiveEnvelope(envelope),
          alreadyRecorded: true,
          movedTo: action.shouldHaveAsked.toRung,
        }
      }

      const approvedMode = action.approvalSource
      if (
        action.status !== 'completed' ||
        !approvedMode ||
        !AUTOMATIC_APPROVAL_SOURCES.includes(approvedMode as Rung)
      ) {
        throw new Error('cannot_say_should_have_asked')
      }

      const autoMode = approvedMode as Rung
      const now = this.clock.now()
      const lower = RUNG_ORDER[Math.max(0, rungIndex(autoMode) - 1)]
      const fromRung = envelope.currentRung
      const targetRung = rungIndex(fromRung) >= rungIndex(autoMode) ? lower : null

      action.shouldHaveAsked = {
        at: now,
        actor,
        approvedMode: autoMode,
        fromRung,
        toRung: targetRung,
        ...(reason ? { reason } : {}),
      }
      action.objectedAt = now
      action.updatedAt = now
      action.events.push({
        at: now,
        type: 'should_have_asked',
        attester: 'human',
        actor,
        detail: targetRung ? `moved down to ${targetRung}` : 'noted (already below approver)',
      })
      await this.store.saveAction(action)

      if (targetRung) {
        await this.demoteEnvelope(
          envelope,
          actor,
          reason || `should have asked on ${action.id}`,
          now,
          targetRung,
          'should_have_asked',
          action.id,
        )
      } else {
        await this.recordObjection(
          envelope,
          actor,
          reason || `should have asked noted on ${action.id}`,
          now,
        )
      }

      const updatedEnv = (await this.getEnvelope(envelope.id))!
      return {
        action,
        envelope: updatedEnv,
        alreadyRecorded: false,
        movedTo: targetRung,
      }
    })
  }

  async tick(): Promise<{ expired: string[]; dispatched: string[]; converted: string[] }> {
    const now = this.clock.now()
    const expired: string[] = []
    const dispatched: string[] = []
    const converted: string[] = []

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
        if (res.convertedToAlwaysAsk) converted.push(a.id)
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

      // Golden rule: failures/anomalies from ANY attester (including self_reported) reset familiarity
      // and demote immediately.
      if (signal.status === 'failed' || signal.status === 'anomaly') {
        action.objectedAt = now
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
            'always_ask',
            'verification_failed',
            action.id,
          )
        }
        return action
      }

      // Golden rule: self_reported 'ok' NEVER raises a rung or increments cleanStreak.
      if (signal.attester === 'self_reported') {
        await this.store.saveAction(action)
        return action
      }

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
        action.objectedAt = now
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
          await this.demoteEnvelope(
            envelope,
            input.actor,
            input.detail ?? 'reconciled_failed',
            now,
            'always_ask',
            'reconciled_failed',
            action.id,
          )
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
      | { mode: 'release'; actor: string; expectedDigest?: string }
      | { mode: 'timer' }
      | { mode: 'immediate'; approvalSource: 'accept_most' | 'autonomous' },
  ): Promise<DispatchResult> {
    return this.serializeAction(actionId, async () => {
      const action = await this.recoverIfOrphaned(await this.store.getAction(actionId))
      if (!action) throw new Error(`Unknown action: ${actionId}`)

      if (TERMINAL_STATUSES.has(action.status) || action.status === 'executing') {
        return { action, alreadyProcessed: true }
      }

      if (trigger.mode === 'release' && action.supervisionRung !== 'wait_then_act') {
        throw new Error('action_not_queued')
      }

      if (
        (trigger.mode === 'approval' || trigger.mode === 'release') &&
        trigger.expectedDigest !== undefined &&
        action.spec.digest !== trigger.expectedDigest
      ) {
        throw new Error('digest_mismatch')
      }

      const now = this.clock.now()

      if (action.expiresAt !== undefined && action.expiresAt !== null && now >= action.expiresAt) {
        action.status = 'expired'
        action.eligibleAfter = null
        action.updatedAt = now
        action.error = 'expired'
        action.events.push({ at: now, type: 'expired', attester: 'system' })
        await this.store.saveAction(action)
        return { action }
      }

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
        if (action.supervisionRung !== 'wait_then_act') {
          return { action, alreadyProcessed: true }
        }
        if (liveEffective === 'always_ask') {
          action.supervisionRung = 'always_ask'
          action.eligibleAfter = null
          action.updatedAt = now
          action.decisionBasis = {
            ...(action.decisionBasis ?? { outcome: 'ask', kind: 'ask' }),
            outcome: 'ask',
            kind: 'ask',
            reason: 'always_ask',
            withdrawnReason: 'live supervision lowered to always_ask before due time',
          }
          action.events.push({
            at: now,
            type: 'converted_to_always_ask',
            attester: 'system',
            detail: 'live supervision lowered to always_ask before timer execution',
          })
          await this.store.saveAction(action)
          return { action, convertedToAlwaysAsk: true }
        }
      }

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

      if (trigger.mode === 'approval') {
        action.approvedBy = trigger.actor
        action.approvedAt = now
        action.approvalSource = 'human'
        action.events.push({
          at: now,
          type: 'approved',
          attester: 'human',
          actor: trigger.actor,
        })
      } else if (trigger.mode === 'release') {
        action.approvedBy = trigger.actor
        action.approvedAt = now
        action.releasedBy = trigger.actor
        action.releasedAt = now
        action.approvalSource = 'wait_then_act'
        action.events.push({
          at: now,
          type: 'released_now',
          attester: 'human',
          actor: trigger.actor,
        })
      } else if (trigger.mode === 'timer') {
        action.approvedAt = now
        action.approvalSource = 'wait_then_act'
        action.events.push({
          at: now,
          type: 'wait_window_elapsed',
          attester: 'system',
        })
      } else if (trigger.mode === 'immediate') {
        action.approvedAt = now
        action.approvalSource = trigger.approvalSource
        action.events.push({
          at: now,
          type:
            trigger.approvalSource === 'accept_most'
              ? 'auto_approved_familiar'
              : 'auto_approved_autonomous',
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
        const isPreconditionRefused =
          typeof err === 'object' &&
          err !== null &&
          (err as { preconditionRefused?: boolean }).preconditionRefused === true
        const message = err instanceof Error ? err.message : String(err)
        if (isPreconditionRefused) {
          action.status = 'cancelled'
          action.error = message
          action.updatedAt = endNow
          action.events.push({
            at: endNow,
            type: 'cancelled_precondition_failed',
            attester: 'system',
            detail: message,
          })
          await this.store.saveAction(action)
          return { action }
        }
        const isUncertain =
          typeof err === 'object' &&
          err !== null &&
          (err as { uncertain?: boolean }).uncertain === true
        action.status = isUncertain ? 'unknown_outcome' : 'failed'
        action.error = message
        action.updatedAt = endNow
        if (!isUncertain) action.objectedAt = endNow
        action.events.push({
          at: endNow,
          type: isUncertain ? 'execution_uncertain' : 'execution_failed',
          attester: 'system',
          detail: message,
        })
        await this.store.saveAction(action)
        if (!isUncertain && trigger.mode !== 'approval') {
          await this.demoteEnvelope(
            envelope,
            'system',
            `execution failed: ${message}`,
            endNow,
            'always_ask',
            'execution_failed',
            action.id,
          )
        }
        return { action }
      } finally {
        this.activeExecutions.delete(action.id)
      }

      const doneNow = this.clock.now()
      action.result = execResult
      action.events.push({ at: doneNow, type: 'executed', attester: 'system' })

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
            const failNow = this.clock.now()
            action.status = 'failed'
            action.error = verifyResult.detail ?? 'verification_failed'
            action.objectedAt = failNow
            action.updatedAt = failNow
            await this.store.saveAction(action)
            await this.demoteEnvelope(
              envelope,
              'verifier',
              verifyResult.detail ?? 'verification_failed',
              failNow,
              'always_ask',
              'verification_failed',
              action.id,
            )
            return { action }
          }
        } catch (err) {
          const failNow = this.clock.now()
          const message = err instanceof Error ? err.message : String(err)
          action.status = 'failed'
          action.error = `verification_error: ${message}`
          action.verification = { status: 'failed', detail: message }
          action.objectedAt = failNow
          action.updatedAt = failNow
          action.events.push({
            at: failNow,
            type: 'verification_failed',
            attester: 'verifier',
            detail: message,
          })
          await this.store.saveAction(action)
          await this.demoteEnvelope(
            envelope,
            'verifier',
            `verification error: ${message}`,
            failNow,
            'always_ask',
            'verification_failed',
            action.id,
          )
          return { action }
        }
      }

      action.status = 'completed'
      action.error = null
      action.updatedAt = this.clock.now()
      await this.store.saveAction(action)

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
    const verified = action.verification?.status === 'verified'
    if (rule.verifyRequired && !verified) return

    if (envelope.state === 'suspended') {
      if (action.approvalSource === 'human' && envelope.suspendedFromRung) {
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

    const expectedSource = EARNED_BY[envelope.currentRung]
    if (!expectedSource || action.approvalSource !== expectedSource) return

    const next = nextRungOnLadder(rule, envelope.currentRung, grant?.ceilingRung)
    if (!next) return

    if (envelope.qualifyingKeys.includes(action.spec.dedupKey)) return

    envelope.qualifyingKeys.push(action.spec.dedupKey)
    envelope.qualifyingActionIds.push(action.id)
    envelope.cleanStreak = envelope.qualifyingKeys.length
    if (action.spec.caller.agentVersion) {
      envelope.qualifiedVersion = action.spec.caller.agentVersion
    }

    const suggestion = this.computeLiveSuggestion(envelope, rule, grant, now)
    if (suggestion && !envelope.promotionCandidate) {
      envelope.promotionCandidate = suggestion
      envelope.events.push({
        at: now,
        type: 'promotion_ready',
        fromRung: envelope.currentRung,
        toRung: suggestion.nextRung,
        detail: `${envelope.cleanStreak} qualifying completed actions`,
      })
      await this.notify({
        type: 'promotion_ready',
        tenant: envelope.tenant,
        envelopeId: envelope.id,
        summary: `${envelope.actor} ready to move up on ${envelope.ruleId}: ${envelope.currentRung} -> ${suggestion.nextRung}`,
      })
    } else if (suggestion) {
      envelope.promotionCandidate = suggestion
    }

    envelope.updatedAt = now
    await this.store.saveEnvelope(envelope)
  }
}
