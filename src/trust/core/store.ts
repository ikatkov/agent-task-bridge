import type { Action, ActionStatus, Grant, TrustEnvelope, TrustStore } from './types.ts'

function clone<T>(value: T): T {
  return structuredClone(value)
}

export interface SerializedStoreState {
  grants: Grant[]
  envelopes: TrustEnvelope[]
  actions: Action[]
}

export class MemoryStore implements TrustStore {
  private readonly grants = new Map<string, Grant>()
  private readonly envelopes = new Map<string, TrustEnvelope>()
  private readonly actions = new Map<string, Action>()

  constructor(initial?: SerializedStoreState) {
    if (initial) this.load(initial)
  }

  load(state: SerializedStoreState): void {
    this.grants.clear()
    this.envelopes.clear()
    this.actions.clear()
    for (const g of state.grants) this.grants.set(g.grantId, clone(g))
    for (const e of state.envelopes) this.envelopes.set(e.id, clone(e))
    for (const a of state.actions) this.actions.set(a.id, clone(a))
  }

  snapshot(): SerializedStoreState {
    return {
      grants: [...this.grants.values()].map(clone),
      envelopes: [...this.envelopes.values()].map(clone),
      actions: [...this.actions.values()].map(clone),
    }
  }

  async getGrant(grantId: string): Promise<Grant | undefined> {
    const g = this.grants.get(grantId)
    return g ? clone(g) : undefined
  }

  async getGrantByToken(token: string): Promise<Grant | undefined> {
    for (const g of this.grants.values()) {
      if (g.token === token) return clone(g)
    }
    return undefined
  }

  async saveGrant(grant: Grant): Promise<void> {
    this.grants.set(grant.grantId, clone(grant))
  }

  async listGrants(tenant?: string): Promise<Grant[]> {
    return [...this.grants.values()]
      .filter((g) => !tenant || g.tenant === tenant)
      .map(clone)
  }

  async getEnvelope(id: string): Promise<TrustEnvelope | undefined> {
    const e = this.envelopes.get(id)
    return e ? clone(e) : undefined
  }

  async saveEnvelope(envelope: TrustEnvelope): Promise<void> {
    this.envelopes.set(envelope.id, clone(envelope))
  }

  async listEnvelopes(tenant?: string): Promise<TrustEnvelope[]> {
    return [...this.envelopes.values()]
      .filter((e) => !tenant || e.tenant === tenant)
      .sort((a, b) => a.id.localeCompare(b.id))
      .map(clone)
  }

  async getAction(id: string): Promise<Action | undefined> {
    const a = this.actions.get(id)
    return a ? clone(a) : undefined
  }

  async findActionByProposalKey(
    tenant: string,
    actor: string,
    proposalKey: string,
  ): Promise<Action | undefined> {
    for (const a of this.actions.values()) {
      if (
        a.tenant === tenant &&
        a.spec.caller.actor === actor &&
        a.spec.proposalKey === proposalKey &&
        a.status !== 'denied'
      ) {
        return clone(a)
      }
    }
    return undefined
  }

  async saveAction(action: Action): Promise<void> {
    this.actions.set(action.id, clone(action))
  }

  async listActions(filter?: {
    tenant?: string
    status?: ActionStatus
    envelopeId?: string
    grantId?: string
  }): Promise<Action[]> {
    return [...this.actions.values()]
      .filter((a) => {
        if (filter?.tenant && a.tenant !== filter.tenant) return false
        if (filter?.status && a.status !== filter.status) return false
        if (filter?.envelopeId && a.envelopeId !== filter.envelopeId) return false
        if (filter?.grantId && a.spec.caller.grantId !== filter.grantId) return false
        return true
      })
      .sort((a, b) => b.createdAt - a.createdAt || b.id.localeCompare(a.id))
      .map(clone)
  }
}
