import {
  RUNG_ORDER,
  type Caller,
  type CapabilityRule,
  type Grant,
  type Rung,
  type TrustEnvelope,
} from './types.ts'

const LEGACY_RUNG_MAP: Record<string, Rung> = {
  always_ask: 'always_ask',
  wait_then_act: 'wait_then_act',
  accept_most: 'accept_most',
  autonomous: 'autonomous',
  ask_first: 'always_ask',
  act_and_report: 'accept_most',
  auto: 'autonomous',
}

export function normalizeRung(value: unknown, fallback: Rung = 'always_ask'): Rung {
  if (typeof value === 'string' && value in LEGACY_RUNG_MAP) {
    return LEGACY_RUNG_MAP[value]
  }
  return fallback
}

export function rungIndex(rung: Rung): number {
  return RUNG_ORDER.indexOf(normalizeRung(rung))
}

export function minRung(...rungs: Array<Rung | undefined | null>): Rung {
  let lowest = RUNG_ORDER.length - 1
  let seen = false
  for (const r of rungs) {
    if (!r) continue
    seen = true
    const idx = rungIndex(r)
    if (idx >= 0 && idx < lowest) lowest = idx
  }
  return seen ? RUNG_ORDER[lowest] : 'always_ask'
}

export function effectiveLadder(rule: CapabilityRule, grantCeiling?: Rung | 'forbid'): Rung[] {
  if (grantCeiling === 'forbid') return []
  const ruleCeiling = rule.ceilingRung ?? rule.startRung ?? 'autonomous'
  const ceiling = grantCeiling ? minRung(ruleCeiling, grantCeiling) : ruleCeiling
  const ceilingIdx = rungIndex(ceiling)
  const base = rule.ladder && rule.ladder.length > 0 ? rule.ladder : [...RUNG_ORDER]
  const deduped: Rung[] = []
  for (const r of base) {
    const norm = normalizeRung(r)
    if (rungIndex(norm) <= ceilingIdx && !deduped.includes(norm)) deduped.push(norm)
  }
  deduped.sort((a, b) => rungIndex(a) - rungIndex(b))
  if (!deduped.length) deduped.push('always_ask')
  return deduped
}

export function nextRungOnLadder(
  rule: CapabilityRule,
  current: Rung,
  grantCeiling?: Rung | 'forbid',
): Rung | null {
  const ladder = effectiveLadder(rule, grantCeiling)
  const currentIdx = rungIndex(current)
  for (const r of ladder) {
    if (rungIndex(r) > currentIdx) return r
  }
  return null
}

export function matchRule(
  rules: readonly CapabilityRule[],
  tool: string,
  facts: Record<string, unknown>,
  caller: Caller,
  defaultRule?: CapabilityRule,
): CapabilityRule {
  for (const rule of rules) {
    if ((rule.tool === tool || rule.tool === '*') && rule.match(facts, caller)) {
      return rule
    }
  }
  return (
    defaultRule ?? {
      id: `${tool}.default`,
      tool,
      description: `Default fail-safe rule for ${tool}`,
      effect: 'permit',
      match: () => true,
      startRung: 'always_ask',
      ceilingRung: 'always_ask',
    }
  )
}

export function computeEffectiveRung(
  rule: CapabilityRule,
  grant: Grant | undefined,
  envelope: TrustEnvelope,
): Rung | 'forbid' {
  if (rule.effect === 'forbid') return 'forbid'
  if (grant?.ceilingRung === 'forbid') return 'forbid'
  if (envelope.state === 'blocked') return 'forbid'
  if (envelope.state === 'suspended') return 'always_ask'
  const policyCeiling = rule.ceilingRung ?? rule.startRung ?? 'autonomous'
  return minRung(policyCeiling, grant?.ceilingRung, envelope.currentRung)
}

export function validateGrant(
  grant: Grant | undefined,
  now: number,
  tool: string,
  ruleId?: string,
  tenant?: string,
): { ok: true } | { ok: false; reason: string } {
  if (!grant) return { ok: false, reason: 'missing_grant' }
  if (tenant && grant.tenant !== tenant) return { ok: false, reason: 'tenant_mismatch' }
  if (grant.revokedAt !== undefined && grant.revokedAt !== null) {
    return { ok: false, reason: 'grant_revoked' }
  }
  if (grant.expiresAt !== undefined && grant.expiresAt !== null && now >= grant.expiresAt) {
    return { ok: false, reason: 'grant_expired' }
  }
  if (grant.allowedTools && !grant.allowedTools.includes(tool) && !grant.allowedTools.includes('*')) {
    return { ok: false, reason: 'tool_not_in_grant' }
  }
  if (
    ruleId &&
    grant.allowedRules &&
    !grant.allowedRules.includes(ruleId) &&
    !grant.allowedRules.includes('*')
  ) {
    return { ok: false, reason: 'rule_not_in_grant' }
  }
  return { ok: true }
}
