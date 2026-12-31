export type Rung = 'ask_first' | 'wait_then_act' | 'act_and_report' | 'auto'

export const RUNG_ORDER: readonly Rung[] = ['ask_first', 'wait_then_act', 'act_and_report', 'auto']

export type RuleEffect = 'permit' | 'forbid'

export type EnvelopeState = 'active' | 'suspended' | 'blocked'

export type ActionStatus =
  | 'denied'
  | 'held'
  | 'executing'
  | 'completed'
  | 'failed'
  | 'rejected'
  | 'vetoed'
  | 'expired'
  | 'cancelled'
  | 'unknown_outcome'

export const TERMINAL_STATUSES: ReadonlySet<ActionStatus> = new Set([
  'denied',
  'completed',
  'failed',
  'rejected',
  'vetoed',
  'expired',
  'cancelled',
  'unknown_outcome',
])

export type Attester = 'system' | 'human' | 'verifier' | 'self_reported'

export interface Caller {
  tenant: string
  actor: string
  onBehalfOf?: string
  grantId?: string
  agentVersion?: string
}

export interface Grant {
  grantId: string
  token: string
  tenant: string
  actor: string
  onBehalfOf?: string
  allowedTools?: string[]
  allowedRules?: string[]
  ceilingRung?: Rung | 'forbid'
  createdAt: number
  expiresAt?: number
  revokedAt?: number
  revokedReason?: string
}

export interface CapabilityRule {
  id: string
  tool: string
  description: string
  effect: RuleEffect
  match: (facts: Record<string, unknown>, caller: Caller) => boolean
  scopeKey?: (facts: Record<string, unknown>, caller: Caller) => string | undefined | null
  startRung?: Rung
  ceilingRung?: Rung
  ladder?: Rung[]
  promoteAfter?: number
  waitWindowMs?: number
  expiresAfterMs?: number
  verifyRequired?: boolean
}

export interface AdapterGuarantees {
  immutablePayload: boolean
  preconditions: boolean
  idempotent: boolean
  independentReadback: boolean
  reversible: boolean
}

export interface PreparedAction {
  facts: Record<string, unknown>
  summary: string
  payload: unknown
  preconditions?: Record<string, unknown>
  proposalKey?: string
  idempotencyKey?: string
  dedupKey?: string
  invalidReason?: string
}

export interface PreconditionCheck {
  ok: boolean
  reason?: string
}

export interface VerifyResult {
  status: 'verified' | 'failed' | 'non_informative'
  attester?: Exclude<Attester, 'self_reported'>
  detail?: string
  observed?: unknown
}

export interface ActionAdapter {
  tool: string
  description: string
  inputSchema: Record<string, unknown>
  guarantees: AdapterGuarantees
  prepare?: (
    args: Record<string, unknown>,
    ctx: { caller: Caller; now: number },
  ) => Promise<PreparedAction> | PreparedAction
  checkPreconditions?: (
    action: Action,
    ctx?: { now: number },
  ) => Promise<PreconditionCheck> | PreconditionCheck
  execute: (action: Action) => Promise<unknown> | unknown
  verify?: (action: Action, result: unknown) => Promise<VerifyResult> | VerifyResult
}

export interface ActionSpec {
  tool: string
  args: Record<string, unknown>
  payload: unknown
  facts: Record<string, unknown>
  summary: string
  preconditions?: Record<string, unknown>
  proposalKey?: string
  idempotencyKey: string
  dedupKey: string
  ruleId: string
  scopeKey?: string | null
  caller: Caller
  digest: string
}

export interface ActionEvent {
  at: number
  type: string
  attester: Attester
  actor?: string
  detail?: string
  data?: Record<string, unknown>
}

export interface Action {
  id: string
  tenant: string
  envelopeId: string
  spec: ActionSpec
  status: ActionStatus
  supervisionRung: Rung | 'forbid'
  createdAt: number
  updatedAt: number
  eligibleAfter?: number | null
  expiresAt?: number | null
  approvedBy?: string | null
  approvedAt?: number | null
  result?: unknown
  error?: string | null
  verification?: VerifyResult | null
  events: ActionEvent[]
}

export interface PromotionCandidate {
  nextRung: Rung
  qualifyingCount: number
  actionIds: string[]
  createdAt: number
}

export interface RestoreCandidate {
  targetRung: Rung
  newVersion?: string
  verifiedActionId: string
  createdAt: number
}

export interface EnvelopeEvent {
  at: number
  type: string
  actor?: string
  detail?: string
  fromRung?: Rung
  toRung?: Rung
}

export interface TrustEnvelope {
  id: string
  tenant: string
  actor: string
  grantId?: string | null
  ruleId: string
  scopeKey?: string | null
  tool: string
  state: EnvelopeState
  currentRung: Rung
  suspendedFromRung?: Rung | null
  suspendedReason?: string | null
  qualifiedVersion?: string | null
  cleanStreak: number
  qualifyingKeys: string[]
  qualifyingActionIds: string[]
  promotionCandidate?: PromotionCandidate | null
  restoreCandidate?: RestoreCandidate | null
  createdAt: number
  updatedAt: number
  events: EnvelopeEvent[]
}

export interface ProposeResult {
  outcome: 'executed' | 'held' | 'denied' | 'failed' | 'unknown_outcome'
  action: Action
  reason?: string
  duplicate?: boolean
}

export interface CancelResult {
  action: Action
  alreadyCancelled: boolean
}

export interface ApproveOptions {
  expectedDigest?: string
}

export interface DispatchResult {
  action: Action
  alreadyProcessed?: boolean
  convertedToAskFirst?: boolean
}

export interface ReportSignal {
  attester: Attester
  status: 'ok' | 'failed' | 'anomaly'
  actor?: string
  detail?: string
}

export interface ReconcileInput {
  outcome: 'completed' | 'failed'
  actor: string
  result?: unknown
  detail?: string
}

export interface Clock {
  now(): number
}

export interface Notification {
  type: 'held' | 'wait_then_act' | 'receipt' | 'promotion_ready' | 'step_down' | 'suspended'
  tenant: string
  actionId?: string
  envelopeId?: string
  summary: string
  at: number
}

export interface Notifier {
  notify(notification: Notification): Promise<void> | void
}

export interface TrustStore {
  getGrant(grantId: string): Promise<Grant | undefined>
  getGrantByToken(token: string): Promise<Grant | undefined>
  saveGrant(grant: Grant): Promise<void>
  listGrants(tenant?: string): Promise<Grant[]>

  getEnvelope(id: string): Promise<TrustEnvelope | undefined>
  saveEnvelope(envelope: TrustEnvelope): Promise<void>
  listEnvelopes(tenant?: string): Promise<TrustEnvelope[]>

  getAction(id: string): Promise<Action | undefined>
  findActionByProposalKey?(tenant: string, actor: string, proposalKey: string): Promise<Action | undefined>
  saveAction(action: Action): Promise<void>
  listActions(filter?: { tenant?: string; status?: ActionStatus; envelopeId?: string; grantId?: string }): Promise<Action[]>
}

export class UncertainExecutionError extends Error {
  readonly uncertain = true
  constructor(message: string) {
    super(message)
    this.name = 'UncertainExecutionError'
  }
}
