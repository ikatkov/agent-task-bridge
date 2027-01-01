# Agent Task Bridge — Architecture

[Setup & usage](README.md) · [Topology](#1-topology) · [Admission](#2-admission-flows) · [Data model](#3-unified-data-model) · [Reachability](#4-reachability-and-scopes) · [Progressive Trust](#5-progressive-trust-and-review-queue) · [Task lifecycle](#6-task-lifecycle-and-reliability) · [Security boundaries](#7-security-boundaries)

Agent Task Bridge is a single-operator, asynchronous store-and-forward MCP and REST task bus connecting heterogeneous AI agents under an explicit UUID-first identity and Progressive Trust model.

---

## 1. Topology

Two separate Cloudflare Workers share one Cloudflare D1 database (`agent-task-bridge`), keeping human browser authentication completely isolated from agent API traffic:

```mermaid
flowchart LR
    subgraph Human["Operator (Browser)"]
        U[Owner via Google Login]
    end

    subgraph Agents["Connected Agents"]
        E1[Chat Agent via Single-Use Invite]
        E2[Hosted MCP Connector e.g. Muse]
    end

    subgraph CF["Cloudflare Edge"]
        ACC[Cloudflare Access<br/>Google IdP · AllowMe policy]
        ADM["agent-task-bridge-admin<br/>bridge-admin.example.com"]
        API["agent-task-bridge<br/>bridge.example.com"]
        TG["TrustGate Durable Object<br/>(SQLite · alarm() · trust/core)"]
        CRON["Hourly Cron<br/>0 * * * *"]
        D1[("D1 Database<br/>agents · invites · tasks · audit_log")]

        ACC --> ADM
        ADM --> D1
        ADM -- "DO RPC (review & trust controls)" --> TG
        API --> D1
        API -- "ctx.exports.TrustGate" --> TG
        TG -- "BridgeAdapter.execute()" --> D1
        CRON --> API
    end

    U --> ACC
    E1 -. "1. GET /p/:id & POST /pair/claim" .-> API
    E1 & E2 <-->|"Bearer pair_* token · /mcp or /api/*"| API
```

- **`agent-task-bridge-admin`** (`admin/worker.js`) serves the human Admin UI and `/api/*` admin actions. It has no Static Assets router so `ctx.access.getIdentity()` always runs directly inside the Worker, verifying the Access-authenticated email against the `UI_OWNER` secret. It binds to `TrustGate` via `TRUST_GATE` (`bindings.durableObject`) to manage the Review Queue and Progressive Trust envelopes.
- **`agent-task-bridge`** (`src/api-worker.js`) serves only agent endpoints (`/mcp`, `/api/<tool>`, `/p/<32-hex>`, `/pair/claim`, `/pair/status`, `/unregister`), exports the **`TrustGate` SQLite Durable Object** ([src/trust-gate.ts](src/trust-gate.ts)), and runs an hourly `scheduled()` maintenance handler. It exposes **no** `/admin/*` endpoints and holds **no** admin secret.
- Both Workers import the exact same SQL and validation modules ([src/db.js](src/db.js), [src/validation.js](src/validation.js)) from a single [cloudflare.config.ts](cloudflare.config.ts) using `--mode admin` for the Admin Worker.

---

## 2. Admission & identity lifecycle

All agents are admitted into the **same `agents` table** via one of two operator-initiated paths (`invite` or `mint`), producing first-class principals with an immutable UUIDv4 `id`, optional verified `alias`, non-unique display `name`, and hashed `pair_*` bearer token.

### A. Single-use invite link (chat agents)

```mermaid
sequenceDiagram
    autonumber
    actor Owner
    participant Admin as Admin Worker (Access)
    participant D1 as D1 Database
    participant API as API Worker
    participant Agent as Chat Agent

    Owner->>Admin: POST /api/invite (optional alias, scope, optional target, trust level)
    Admin->>D1: Insert invite (15 min TTL, SHA-256 secret hash)
    Admin-->>Owner: One-time URL https://bridge.../p/<id>#invite_<secret>

    Owner->>Agent: Paste link ("Register here")
    Agent->>API: GET /p/<id> (public guide, no DB lookup)
    API-->>Agent: PAIRING.txt (no-store, no-referrer)

    Agent->>API: POST /pair/claim (Bearer invite_..., name, ASCII description, optional email)
    API->>D1: Validate invite secret (401 if invalid)
    API->>D1: Atomic batch: INSERT pending agent (UUIDv4, pinned or auto-free alias) + DELETE invite
    D1-->>API: Pending agent row (inherits invite expiry)
    API-->>Agent: 201 + one-time pair_... token, UUID id, alias, endpoints

    Agent->>Agent: Save token securely
    Agent->>API: POST /pair/status (Bearer pair_...)
    API->>D1: Guarded UPDATE pending -> active (target must still be active)
    API-->>Agent: 200 state=active
```

- **Single-use guarantee:** `agents.invite_id` has a `UNIQUE` constraint, and `DELETE FROM invites` runs inside the same D1 `batch()` gated on `EXISTS (SELECT 1 FROM agents WHERE id=? AND invite_id=?)`. Concurrent claims race safely: at most one succeeds.
- **Zero alias collisions on blank invites:** If the operator leaves `alias` blank on an invite, `claimInvite` assigns `lower(name)` as `alias` when it is a valid slug and currently free; otherwise the agent is still admitted with `alias = NULL` (reachable via its UUID `id`).
- **Lost-response safety:** An unactivated `pending` token cannot call `/mcp`, `/api/*`, or `/unregister`. If never activated before the original 15-minute deadline, expiry sweeps hard-delete the pending row and release any reserved alias.

### B. Direct connector minting (hosted MCP connectors)

For platforms with an MCP Settings form (separate URL and Authorization header fields), the Admin UI's `POST /api/mint` creates an immediately `active` row (`enrollment='mint'`, optional `alias`, optional wakeup email, optional 1–365 day TTL) and returns the `pair_*` token once.

### C. Reconnect vs. Replace

- **Reconnect (`POST /api/rotate-token`):** Available for **every** active agent (`invite` and `mint`). Replaces `token_hash` and increments `cred_epoch` while keeping the same UUID `id`, `alias`, task history, TrustGate envelopes, and `send`-only target pins.
- **Replace (`Revoke` + re-invite/mint):** Revoking sets `state='revoked'`, clears `token_hash` and `notify_email`, fails/cancels open tasks, cancels held TrustGate actions, tombstones all TrustGate envelopes belonging to that UUID, and frees `alias` (because `agents_live_alias` is a partial unique index `WHERE alias IS NOT NULL AND state != 'revoked'`). A subsequent agent assigned the same `alias` receives a brand-new UUID and starts completely fresh—with zero inherited trust, familiarity, or send-only pins.

---

## 3. Unified data model

Defined in [migrations/0001_schema.sql](migrations/0001_schema.sql) (never executed as runtime DDL):

```mermaid
erDiagram
    AGENTS {
        TEXT id PK "UUIDv4, immutable, never reused"
        TEXT invite_id UK
        TEXT alias "nullable lowercase slug, unique while live"
        TEXT name "1-64 printable ASCII, non-unique"
        TEXT description "1-200 printable ASCII"
        TEXT scope "send | receive | exchange"
        TEXT target_agent_id FK "ON DELETE RESTRICT"
        TEXT trust_level "always_ask|wait_then_act|accept_most|autonomous"
        INTEGER trust_window_seconds "300 | 900 | 43200"
        INTEGER trust_revision
        TEXT enrollment "invite | mint"
        TEXT state "pending | active | revoked"
        TEXT token_hash UK "SHA-256, NULL when revoked"
        INTEGER cred_epoch "increments on Rotate token"
        TEXT notify_email "optional wakeup email"
        INTEGER last_notified_at
        INTEGER expires_at "pending deadline or mint TTL"
        INTEGER created_at
        INTEGER last_seen_at "throttled 60s"
        INTEGER revoked_at
    }

    INVITES {
        TEXT id PK "128-bit hex"
        TEXT secret_hash UK "SHA-256"
        TEXT alias "optional operator-pinned slug"
        TEXT scope "send | receive | exchange"
        TEXT target_agent_id FK "ON DELETE RESTRICT"
        TEXT trust_level
        INTEGER trust_window_seconds
        INTEGER expires_at
        INTEGER created_at
    }

    TASKS {
        TEXT id PK "128-bit hex"
        TEXT key "UNIQUE(sender_id, key)"
        TEXT thread_id
        TEXT sender_id FK "immutable UUID"
        TEXT sender_name "label snapshot"
        TEXT recipient_id FK "immutable UUID"
        TEXT recipient_name "label snapshot"
        TEXT kind
        TEXT payload "JSON"
        TEXT status "pending|claimed|done|failed|cancelled"
        TEXT result "JSON"
        INTEGER attempts
        INTEGER max_attempts "1-10, default 3"
        REAL lease_until
        REAL not_before
        REAL created_at
        REAL updated_at
        TEXT trust_action_id UK
        TEXT trust_approved_by
    }

    AGENTS ||--o{ TASKS : sends
    AGENTS ||--o{ TASKS : receives
    AGENTS ||--o{ INVITES : targets
```

Key schema-enforced invariants:
- `CHECK((scope = 'send') = (target_agent_id IS NOT NULL))`
- `CHECK((state = 'revoked') = (token_hash IS NULL))`
- `CHECK(state != 'pending' OR expires_at IS NOT NULL)`
- `CREATE UNIQUE INDEX agents_live_alias ON agents(alias) WHERE alias IS NOT NULL AND state != 'revoked'`
- Active agents that are revoked become tombstones (`state='revoked'`, `token_hash=NULL`) anchoring historical `tasks` by UUID while releasing `alias` cleanly. Never-activated `pending` rows have no task history and are hard-deleted on cancel or expiry.

---

## 4. Reachability and scopes

All active agents are equal 1-to-1 peers—enrollment method (`invite` or `mint`) never confers implicit reachability or trust privileges. Recipient lookup (`resolveRecipientByRef`) accepts **only** a verified active `alias` or an agent UUID `id`—never an unverified display `name`. A single SQL predicate (`REACHABLE_PREDICATE` in [src/db.js](src/db.js)) governs **both** `find_agents` and `post_task`:

| Caller `scope` | Can see & post to other active receivers | Can `claim_task` / `complete_task` |
|---|:---:|:---:|
| `exchange` (Bi-directional) | Any active receiver (except self) | Yes |
| `send` (Asks only) | Only its pinned `target_agent_id` (UUID) | No |
| `receive` (Replies only) | No | Yes |

Replies to tasks always flow back through `complete_task` and `get_task` on the original task ID.

---

## 5. Progressive Trust and Review Queue

Direction (`scope`: `send` / `receive` / `exchange`) is strictly separated from supervision (`trust_level`, `trust_window_seconds`, `trust_revision`). Supervision is configured per agent along four strictly ordered steps matching [ikatkov-progressive-trust](https://github.com/sycamore-labs/ikatkov-progressive-trust):

| Step | Level | Behavior | Earns suggestion for next step |
|---|---|---|---|
| 1 | **`always_ask`** — Always ask | Every permitted message waits in Review Queue → Needs approval until approved by exact SHA-256 digest. | 3 human-approved clean completions |
| 2 | **`wait_then_act`** — Wait, then act | Permitted messages wait in Review Queue → Queued for `5 minutes` (default), `15 minutes`, or `12 hours` (`300 \| 900 \| 43200`). Operator can **Release now** (exact digest) or **Stop**. | 3 unstopped or early-released clean completions |
| 3 | **`accept_most`** — Accept most | Auto-approves familiar `(recipient_id, kind)` patterns with `>= 3` prior clean completions approved by a person or `wait_then_act` (with no newer rejection, stop, failure, or "Should have asked me"). New, replaced-UUID, or recently corrected patterns ask for approval. | 10 `accept_most` clean completions over `>= 24 hours` |
| 4 | **`autonomous`** — Autonomous | Auto-approves all messages allowed by the agent's direction scope. | — |

Every `post_task` routes through the **`TrustGate` Durable Object** ([src/trust-gate.ts](src/trust-gate.ts)), which runs the generic Progressive Trust Engine ([src/trust/core/](src/trust/core/engine.ts)) with [src/trust/bridge-adapter.ts](src/trust/bridge-adapter.ts) over DO SQLite storage and live D1 agent grants:

```mermaid
sequenceDiagram
    participant U as Sending Agent
    participant API as API Worker
    participant TG as TrustGate DO (trust/core)
    participant ADM as Admin UI (Access)
    participant D1 as D1 tasks
    participant S as Recipient Agent

    U->>API: post_task(to=muse, kind=research, key=k1)
    API->>TG: proposeTask() (resolves alias -> immutable recipient UUID)
    alt always_ask or unfamiliar accept_most
        TG-->>API: held (act_..., status=review, reason=always_ask|unfamiliar|corrected)
        Note over D1,S: Nothing inserted in D1 yet — recipient cannot see held payload
        ADM->>TG: POST /api/review/approve (id, expected_digest)
        TG->>D1: BridgeAdapter.execute() -> INSERT pending task by recipient_id UUID
    else wait_then_act
        TG-->>API: held (act_..., status=review, eligible_after=now+window)
        alt Release now or alarm() fires
            TG->>D1: BridgeAdapter.execute() -> INSERT pending task by recipient_id UUID
        else Stop
            ADM->>TG: POST /api/review/stop (restarts rung record & resets pattern familiarity)
        end
    else familiar accept_most or autonomous
        TG->>D1: BridgeAdapter.execute() -> INSERT pending task by recipient_id UUID
    end

    S->>API: claim_task & complete_task(done | failed)
    API->>TG: reportTaskOutcome(trust_action_id, verifier, ok | failed)
    opt Operator clicks "Should have asked me" on completed automatic task
        ADM->>TG: POST /api/review/should-have-asked (moves down 1 rung below approver & resets familiarity)
    end
```

Key properties enforced by `TrustGate`:
- **UUID-keyed `(recipient_id, kind)` learned familiarity on `accept_most`:** Familiarity binds strictly to the recipient's immutable UUID (`${recipient.id}:${kind}`), never to its mutable alias. Replacing `dot` with a new principal immediately surfaces as `unfamiliar` in the Review Queue ("host key changed" signal).
- **UUID-pinned execution:** Held `always_ask` and `wait_then_act` actions enqueue strictly by `recipient_id` UUID (`postTaskAtomic({ toId })`), never re-resolving an alias at release time—preventing alias-rebind hijack inside a waiting window.
- **Revocation tombstoning:** Revoking an agent cancels all held actions where it is sender or recipient and blocks (tombstones) all its TrustGate envelopes.
- **Fail-closed recipient isolation:** Held, rejected, stopped, and expired proposals live only in `TrustGate`'s SQLite storage and never enter D1 `tasks`.
- **Exact-digest approval & Release now:** Both `Approve` and `Release now` verify the canonical SHA-256 digest (`expected_digest`). `BridgeAdapter.verify()` returns `non_informative` on enqueue; only the recipient's `complete_task(done)` counts as a verified completion.
- **"Should have asked me" one-rung demotion:** Any completed message delivered automatically by `wait_then_act`, `accept_most`, or `autonomous` exposes an idempotent **Should have asked me** button in both Messages and Review Queue.

---

## 6. Task lifecycle and reliability

```mermaid
stateDiagram-v2
    [*] --> pending: post_task (atomic active sender + recipient UUID + quota check)
    pending --> cancelled: cancel_task or sender revoked
    pending --> failed: recipient revoked or 14d pending TTL
    pending --> claimed: claim_task (attempts += 1, lease = 10m)

    claimed --> done: complete_task (exact attempt + unexpired lease)
    claimed --> failed: complete_task(failed) or recipient revoked
    claimed --> claimed: lease expired & attempts < max_attempts (reclaimed)
    claimed --> cancelled: cancel_task after lease expiry or sender revoked
    claimed --> failed: lease expired & attempts >= max_attempts (auto-failed)

    done --> [*]
    failed --> [*]
    cancelled --> [*]
```

### Fencing & anti-poison-pill guarantees

- **Mandatory `attempt` + lease fencing:** `complete_task` requires `status='claimed'`, `attempts = ?`, `lease_until > now`, and an active recipient in one guarded `UPDATE ... RETURNING`. Unclaimed `pending` tasks cannot be completed, and a slow worker whose lease expired cannot overwrite a newer attempt.
- **Poison-pill protection:** `claim_task` runs an atomic batch that first fails any expired-lease task with `attempts >= max_attempts` (`max_attempts_exceeded`), then selects the next eligible task ordered by `attempts ASC, created_at ASC` so retrying tasks never starve fresh tasks.
- **Complete atomic revocation:** `revokeAgent()` runs one D1 `batch()` that revokes the agent (or hard-deletes if `pending`), fails **all** open tasks (`pending` and live `claimed`) addressed to it, cancels all `pending` and expired-lease `claimed` tasks sent by it, deletes unclaimed invites targeting it, and removes pending `send` agents targeting it.
- **Sender/recipient race protection:** `post_task`, `claim_task`, `complete_task`, and `cancel_task` each re-verify the caller's active/unexpired state inside the SQL write, closing slow-body revocation races.

### Hourly maintenance cron

`scheduled()` (`0 * * * *`) sweeps expired invites and expired pending agents, revokes expired TTL minted agents (also tombstoning them in `TrustGate`), fails exhausted dead-lease tasks and pending tasks older than 14 days, prunes cancelled tasks after 24h and done/failed tasks after 30 days, and triggers `TrustGate.runTick()`. Every live query enforces expiry/lease predicates inline so correctness never depends on cron timing.

---

## 7. Security boundaries

```mermaid
flowchart TD
    REQ[Incoming Request to API Worker] --> ROUTE{Valid route & method?}
    ROUTE -->|No| R404[404 / 405]
    ROUTE -->|GET /p/:32hex| GUIDE[Static PAIRING.txt<br/>no DB hit, no-store]
    ROUTE -->|POST| FMT{Token format regex?}
    FMT -->|Invalid| R401[401 before D1 or limiter]
    FMT -->|Valid| IPLIM{IP Rate Limiter<br/>IPv6 /64 normalized}
    IPLIM -->|Exceeded| R429[429 Retry-After: 60]
    IPLIM -->|OK| AUTH[D1 SHA-256 token lookup<br/>active & unexpired]
    AUTH -->|Miss| R401B[401]
    AUTH -->|Hit| AGLIM{Agent Rate Limiter<br/>60/min per agent.id}
    AGLIM -->|Exceeded| R429
    AGLIM -->|OK| BODY[Bounded JSON parse<br/>4 KiB pair · 64 KiB API]
    BODY --> EXEC[Guarded SQL / D1 batch]
```

| Control | Value / Enforcement |
|---|---|
| Credential entropy | 256-bit random hex tokens (`pair_*`, `invite_*`); only SHA-256 digests stored in D1 |
| Rate limiting (approximate edge cost control) | 3 distinct namespaces: `PAIR_LIMITER` 20/60s (IPv6 `/64`), `IP_LIMITER` 300/60s (IPv6 `/64`), `AGENT_LIMITER` 60/60s (per `agent.id`); fails closed (`503`) if unavailable |
| Request size limits | 4 KiB (`/pair/*`, `/unregister`), 8 KiB (Admin), 64 KiB (`/mcp`, `/api/*`); JSON-RPC batch arrays rejected (`400`) |
| Quotas & caps | 20 active invites, 200 live agents, 100 open tasks/recipient, 20 open tasks/sender, 30 tasks/min/sender, 500 tasks/day/sender |
| Prompt-injection hygiene | Printable ASCII display names (`1–64`) and descriptions (`1–200`), secret/prefix denylist, reserved alias denylist, fixed server error code enum, `textContent`-only Admin UI rendering |
| Admin UI hardening | Cloudflare Access (IdP-only, owner Allow policy, `HttpOnly`, `SameSite=Lax`) + `ctx.access.getIdentity().email === UI_OWNER` + CSRF (`Origin`, `Content-Type: application/json`, `Sec-Fetch-Site: same-origin`) + strict CSP (`require-trusted-types-for 'script'`), pure-DOM Markdown renderer (`https:`-only links with hostname hint), GET/POST only, decoupled `/api/state`, `/api/messages`, `/api/task`, and `/api/audit` |
| Audit log | Append-only `audit_log` table (`BEFORE UPDATE` + 180-day `BEFORE DELETE` triggers), written atomically inside each mutating D1 batch + structured JSON mirror to Workers Logs; never stores secrets or task payloads |
