import { normalizeRung } from './policy.ts'
import {
  DEFAULT_WAIT_WINDOW_MS,
  type Action,
  type ActionStatus,
  type Grant,
  type TrustEnvelope,
  type TrustStore,
} from './types.ts'

export interface SqlCursorLike {
  toArray(): Record<string, unknown>[]
}

export interface SqlStorageLike {
  exec(query: string, ...bindings: unknown[]): SqlCursorLike
}

export interface ExternalGrantResolver {
  getGrant(grantId: string): Promise<Grant | undefined>
  getGrantByToken?(token: string): Promise<Grant | undefined>
  listGrants?(tenant?: string): Promise<Grant[]>
}

function hydrateEnvelope(raw: TrustEnvelope): TrustEnvelope {
  const currentRung = normalizeRung(raw.currentRung, 'always_ask')
  return {
    ...raw,
    currentRung,
    waitWindowMs: typeof raw.waitWindowMs === 'number' && raw.waitWindowMs > 0 ? raw.waitWindowMs : DEFAULT_WAIT_WINDOW_MS,
    revision: typeof raw.revision === 'number' ? raw.revision : 0,
    recordStartedAt: typeof raw.recordStartedAt === 'number' ? raw.recordStartedAt : raw.createdAt,
    suspendedFromRung: raw.suspendedFromRung ? normalizeRung(raw.suspendedFromRung) : null,
    promotionCandidate: raw.promotionCandidate
      ? {
          ...raw.promotionCandidate,
          nextRung: normalizeRung(raw.promotionCandidate.nextRung),
          reasons: Array.isArray(raw.promotionCandidate.reasons) ? raw.promotionCandidate.reasons : [],
        }
      : null,
    restoreCandidate: raw.restoreCandidate
      ? {
          ...raw.restoreCandidate,
          targetRung: normalizeRung(raw.restoreCandidate.targetRung),
        }
      : null,
  }
}

function hydrateAction(raw: Action): Action {
  const supervisionRung =
    raw.supervisionRung === 'forbid' ? 'forbid' : normalizeRung(raw.supervisionRung, 'always_ask')
  const spec = raw.spec
    ? {
        ...raw.spec,
        patternKey: raw.spec.patternKey || raw.spec.scopeKey || raw.spec.ruleId,
      }
    : raw.spec
  return {
    ...raw,
    supervisionRung,
    spec,
    approvalSource: raw.approvalSource ?? (raw.approvedBy ? 'human' : null),
    releasedBy: raw.releasedBy ?? null,
    releasedAt: raw.releasedAt ?? null,
    decisionBasis: raw.decisionBasis ?? null,
    shouldHaveAsked: raw.shouldHaveAsked ?? null,
    objectedAt: raw.objectedAt ?? null,
  }
}

// Generic SQLite-backed TrustStore compatible with Cloudflare Durable Object `ctx.storage.sql`.
// Optionally delegates grant lookups to an external source of truth (e.g., an app's D1 table)
// so credentials are never duplicated or stored in plaintext.
export class SqlTrustStore implements TrustStore {
  private readonly sql: SqlStorageLike
  private readonly grantResolver?: ExternalGrantResolver

  constructor(sql: SqlStorageLike, options?: { grantResolver?: ExternalGrantResolver }) {
    this.sql = sql
    this.grantResolver = options?.grantResolver
    this.initSchema()
  }

  private initSchema(): void {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS trust_grants (
        grant_id TEXT PRIMARY KEY,
        token TEXT UNIQUE NOT NULL,
        tenant TEXT NOT NULL,
        data TEXT NOT NULL
      )
    `)
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS trust_envelopes (
        id TEXT PRIMARY KEY,
        tenant TEXT NOT NULL,
        actor TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        data TEXT NOT NULL
      )
    `)
    this.sql.exec(`
      CREATE INDEX IF NOT EXISTS trust_envelopes_tenant_idx
      ON trust_envelopes (tenant, updated_at DESC)
    `)
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS trust_actions (
        id TEXT PRIMARY KEY,
        tenant TEXT NOT NULL,
        actor TEXT NOT NULL,
        envelope_id TEXT NOT NULL,
        grant_id TEXT,
        proposal_key TEXT,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        data TEXT NOT NULL
      )
    `)
    this.sql.exec(`
      CREATE INDEX IF NOT EXISTS trust_actions_status_idx
      ON trust_actions (status, created_at DESC)
    `)
    this.sql.exec(`
      CREATE INDEX IF NOT EXISTS trust_actions_proposal_idx
      ON trust_actions (tenant, actor, proposal_key)
      WHERE proposal_key IS NOT NULL
    `)
    this.sql.exec(`
      CREATE INDEX IF NOT EXISTS trust_actions_grant_idx
      ON trust_actions (grant_id, status)
      WHERE grant_id IS NOT NULL
    `)
    this.sql.exec(`
      CREATE INDEX IF NOT EXISTS trust_actions_envelope_idx
      ON trust_actions (envelope_id, status)
    `)
  }

  async getGrant(grantId: string): Promise<Grant | undefined> {
    if (this.grantResolver) {
      const resolved = await this.grantResolver.getGrant(grantId)
      if (resolved) return resolved
    }
    const rows = this.sql.exec('SELECT data FROM trust_grants WHERE grant_id = ?', grantId).toArray()
    return rows[0] ? (JSON.parse(String(rows[0].data)) as Grant) : undefined
  }

  async getGrantByToken(token: string): Promise<Grant | undefined> {
    if (this.grantResolver?.getGrantByToken) {
      const resolved = await this.grantResolver.getGrantByToken(token)
      if (resolved) return resolved
    }
    const rows = this.sql.exec('SELECT data FROM trust_grants WHERE token = ?', token).toArray()
    return rows[0] ? (JSON.parse(String(rows[0].data)) as Grant) : undefined
  }

  async saveGrant(grant: Grant): Promise<void> {
    this.sql.exec(
      `INSERT OR REPLACE INTO trust_grants (grant_id, token, tenant, data)
       VALUES (?, ?, ?, ?)`,
      grant.grantId,
      grant.token,
      grant.tenant,
      JSON.stringify(grant),
    )
  }

  async listGrants(tenant?: string): Promise<Grant[]> {
    if (this.grantResolver?.listGrants) {
      return this.grantResolver.listGrants(tenant)
    }
    const rows = tenant
      ? this.sql.exec('SELECT data FROM trust_grants WHERE tenant = ?', tenant).toArray()
      : this.sql.exec('SELECT data FROM trust_grants').toArray()
    return rows.map((r) => JSON.parse(String(r.data)) as Grant)
  }

  async getEnvelope(id: string): Promise<TrustEnvelope | undefined> {
    const rows = this.sql.exec('SELECT data FROM trust_envelopes WHERE id = ?', id).toArray()
    return rows[0] ? hydrateEnvelope(JSON.parse(String(rows[0].data)) as TrustEnvelope) : undefined
  }

  async saveEnvelope(envelope: TrustEnvelope): Promise<void> {
    this.sql.exec(
      `INSERT OR REPLACE INTO trust_envelopes (id, tenant, actor, updated_at, data)
       VALUES (?, ?, ?, ?, ?)`,
      envelope.id,
      envelope.tenant,
      envelope.actor,
      envelope.updatedAt,
      JSON.stringify(envelope),
    )
  }

  async listEnvelopes(tenant?: string): Promise<TrustEnvelope[]> {
    const rows = tenant
      ? this.sql
          .exec('SELECT data FROM trust_envelopes WHERE tenant = ? ORDER BY updated_at DESC', tenant)
          .toArray()
      : this.sql.exec('SELECT data FROM trust_envelopes ORDER BY updated_at DESC').toArray()
    return rows.map((r) => hydrateEnvelope(JSON.parse(String(r.data)) as TrustEnvelope))
  }

  async getAction(id: string): Promise<Action | undefined> {
    const rows = this.sql.exec('SELECT data FROM trust_actions WHERE id = ?', id).toArray()
    return rows[0] ? hydrateAction(JSON.parse(String(rows[0].data)) as Action) : undefined
  }

  async findActionByProposalKey(
    tenant: string,
    actor: string,
    proposalKey: string,
  ): Promise<Action | undefined> {
    const rows = this.sql
      .exec(
        `SELECT data FROM trust_actions
         WHERE tenant = ? AND actor = ? AND proposal_key = ? AND status != 'denied'
         ORDER BY created_at DESC LIMIT 1`,
        tenant,
        actor,
        proposalKey,
      )
      .toArray()
    return rows[0] ? hydrateAction(JSON.parse(String(rows[0].data)) as Action) : undefined
  }

  async saveAction(action: Action): Promise<void> {
    this.sql.exec(
      `INSERT OR REPLACE INTO trust_actions
         (id, tenant, actor, envelope_id, grant_id, proposal_key, status, created_at, data)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      action.id,
      action.tenant,
      action.spec.caller.actor,
      action.envelopeId,
      action.spec.caller.grantId ?? null,
      action.spec.proposalKey ?? null,
      action.status,
      action.createdAt,
      JSON.stringify(action),
    )
  }

  async listActions(filter?: {
    tenant?: string
    status?: ActionStatus
    envelopeId?: string
    grantId?: string
  }): Promise<Action[]> {
    const clauses: string[] = []
    const binds: unknown[] = []
    if (filter?.tenant) {
      clauses.push('tenant = ?')
      binds.push(filter.tenant)
    }
    if (filter?.status) {
      clauses.push('status = ?')
      binds.push(filter.status)
    }
    if (filter?.envelopeId) {
      clauses.push('envelope_id = ?')
      binds.push(filter.envelopeId)
    }
    if (filter?.grantId) {
      clauses.push('grant_id = ?')
      binds.push(filter.grantId)
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : ''
    const rows = this.sql
      .exec(`SELECT data FROM trust_actions ${where} ORDER BY created_at DESC, id DESC`, ...binds)
      .toArray()
    return rows.map((r) => hydrateAction(JSON.parse(String(r.data)) as Action))
  }
}
