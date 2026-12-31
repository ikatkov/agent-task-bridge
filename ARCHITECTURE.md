# Agent Task Bridge — Architecture

[Setup & usage](README.md) · [Topology](#1-topology) · [Admission](#2-admission-flows) · [Data model](#3-unified-data-model) · [Reachability](#4-reachability-and-scopes) · [Progressive Trust](#5-progressive-trust-and-review-queue) · [Task lifecycle](#6-task-lifecycle-and-reliability) · [Security boundaries](#7-security-boundaries)

Agent Task Bridge is a single-operator, asynchronous store-and-forward MCP and REST task bus connecting local coding sessions and hosted external AI agents.

---

## 1. Topology

Two separate Cloudflare Workers share one Cloudflare D1 database (`agent-task-bridge`), keeping human browser authentication completely isolated from agent API traffic:

```mermaid
flowchart LR
    subgraph Human["Operator (Browser)"]
        U[Owner via Google Login]
    end

    subgraph External["External Agents"]
        E1[Autonomous HTTP Agent]
        E2[Hosted MCP Connector e.g. Muse]
    end

    subgraph Local["Local Coding Sessions"]
        L1[Claude Code / Codex / Paseo]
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
    E1 & E2 & L1 <-->|"Bearer token · /mcp or /api/*"| API
```

- **`agent-task-bridge-admin`** (`admin/worker.js`) serves the human Admin UI and `/api/*` admin actions. It has no Static Assets router so `ctx.access.getIdentity()` always runs directly inside the Worker, verifying the Access-authenticated email against the `UI_OWNER` secret. It binds to `TrustGate` via `TRUST_GATE` (`bindings.durableObject`) to manage the Review Queue and Progressive Trust envelopes.
- **`agent-task-bridge`** (`src/api-worker.js`) serves only agent endpoints (`/mcp`, `/api/<tool>`, `/p/<32-hex>`, `/pair/claim`, `/pair/status`, `/register`, `/unregister`), exports the **`TrustGate` SQLite Durable Object** ([src/trust-gate.ts](src/trust-gate.ts)), and runs an hourly `scheduled()` maintenance handler. It exposes **no** `/admin/*` endpoints and holds **no** admin secret.
- Both Workers import the exact same SQL and validation modules ([src/db.js](src/db.js), [src/validation.js](src/validation.js)) from a single [cloudflare.config.ts](cloudflare.config.ts) using `--mode admin` for the Admin Worker.

---

## 2. Admission flows

All three admission paths write into the **same `agents` table**, producing first-class identities with individual hashed bearer tokens, scopes, descriptions, and unified revocation.

### A. Single-use invite link (autonomous external agents)

```mermaid
sequenceDiagram
    autonumber
    actor Owner
    participant Admin as Admin Worker (Access)
    participant D1 as D1 Database
    participant API as API Worker
    participant Agent as External Agent

    Owner->>Admin: POST /api/invite (scope, optional target)
    Admin->>D1: Insert invite (15 min TTL, SHA-256 secret hash)
    Admin-->>Owner: One-time URL https://bridge.../p/<id>#invite_<secret>

    Owner->>Agent: Paste link ("Register here")
    Agent->>API: GET /p/<id> (public guide, no DB lookup)
    API-->>Agent: PAIRING.txt (no-store, no-referrer)

    Agent->>API: POST /pair/claim (Bearer invite_..., name, ASCII description)
    API->>D1: Validate invite secret (401 if invalid — no name oracle)
    API->>D1: Atomic batch: INSERT pending agent + DELETE invite if inserted
    alt Name collision
        D1-->>API: 0 rows inserted (invite preserved)
        API-->>Agent: 409 claim_conflict (may retry once)
    else Claimed
        D1-->>API: Pending agent row (inherits invite expiry)
        API-->>Agent: 201 + one-time pair_... token
    end

    Agent->>Agent: Save token securely
    Agent->>API: POST /pair/status (Bearer pair_...)
    API->>D1: Guarded UPDATE pending -> active (target must still be active)
    API-->>Agent: 200 state=active
```

- **Single-use guarantee:** `agents.invite_id` has a `UNIQUE` constraint, and `DELETE FROM invites` runs inside the same D1 `batch()` gated on `EXISTS (SELECT 1 FROM agents WHERE id=? AND invite_id=?)`. Concurrent claims race safely: at most one succeeds; a name collision leaves the invite usable.
- **Lost-response safety:** An unactivated `pending` token cannot call `/mcp`, `/api/*`, or `/unregister`. If never activated before the original 15-minute deadline, expiry sweeps hard-delete the pending row and free the name.

### B. Direct connector minting (hosted MCP connectors)

For platforms like Meta Muse where you paste an MCP URL and Bearer token into Settings, the Admin UI's `POST /api/mint` creates an immediately `active` row (`enrollment='mint'`, optional 1–365 day TTL) and returns the `pair_*` token once.

### C. Local workspace self-enrollment

When `REGISTRATION_TOKEN` is configured on the API Worker, local sessions (Claude Code, Codex, Paseo) use [skills/agent-task-bridge/scripts/bridge.py](skills/agent-task-bridge/scripts/bridge.py) to `POST /register` with a contextual name and optional ASCII description. The helper stores the issued `agent_*` token in `.context/agent-task-bridge/<session-hash>.json` (`0600`, git-ignored, atomic publish).

---

## 3. Unified data model

Defined in [migrations/0001_v2_schema.sql](migrations/0001_v2_schema.sql) (never executed as runtime DDL):

```mermaid
erDiagram
    AGENTS {
        TEXT id PK
        TEXT invite_id UK
        TEXT name UK "COLLATE NOCASE"
        TEXT description "1-200 printable ASCII"
        TEXT scope "send | receive | exchange"
        TEXT target_agent_id FK "ON DELETE RESTRICT"
        TEXT enrollment "invite | register | mint"
        TEXT state "pending | active | revoked"
        TEXT token_hash UK "SHA-256, NULL when revoked"
        INTEGER expires_at "pending deadline or mint TTL"
        INTEGER created_at
        INTEGER last_seen_at "throttled 60s"
        INTEGER revoked_at
    }

    INVITES {
        TEXT id PK
        TEXT secret_hash UK "SHA-256"
        TEXT scope "send | receive | exchange"
        TEXT target_agent_id FK "ON DELETE RESTRICT"
        INTEGER expires_at
        INTEGER created_at
    }

    TASKS {
        TEXT id PK "128-bit hex"
        TEXT key "UNIQUE(sender_id, key)"
        TEXT thread_id
        TEXT sender_id FK
        TEXT sender_name
        TEXT recipient_id FK
        TEXT recipient_name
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
    }

    AGENTS ||--o{ TASKS : sends
    AGENTS ||--o{ TASKS : receives
    AGENTS ||--o{ INVITES : targets
```

Key schema-enforced invariants:
- `CHECK((scope = 'send') = (target_agent_id IS NOT NULL))`
- `CHECK((state = 'revoked') = (token_hash IS NULL))`
- `CHECK(state != 'pending' OR expires_at IS NOT NULL)`
- Active agents that are revoked become permanent tombstones (`state='revoked'`, `token_hash=NULL`) so names cannot be hijacked to impersonate prior history. Never-activated `pending` rows have no task history and are hard-deleted on cancel or expiry.

---

## 4. Reachability and scopes

A single SQL predicate (`REACHABLE_PREDICATE` in [src/db.js](src/db.js)) governs **both** `find_agents` and `post_task`, so discovery and delivery permissions cannot diverge:

| Caller (`scope` / `enrollment`) | Can see & post to external (`invite`/`mint`) receivers | Can see & post to local (`register`) sessions | Can `claim_task` / `complete_task` |
|---|:---:|:---:|:---:|
| `exchange` / `register` (local) | Yes | Yes | Yes |
| `exchange` / `invite` or `mint` (external) | Yes | **Only if `allow_local_ingress = 1`** (always routed through `TrustGate`) | Yes |
| `send` / any | Only its pinned `target_agent_id` | Only if explicitly pinned as `target_agent_id` | No |
| `receive` / any | No | No | Yes |

Replies to tasks initiated by local sessions always flow back through `complete_task` and `get_task` without requiring external agents to post new tasks to local sessions.

---

## 5. Progressive Trust and Review Queue

Direction (`scope`: `send` / `receive` / `exchange`) is strictly separated from supervision (`trust_mode`, `ceiling_rung`, `allow_local_ingress`, added in [migrations/0003_progressive_trust.sql](migrations/0003_progressive_trust.sql)).

Supervised agents—including any external agent permitted to message local swarm sessions—route `post_task` through the **`TrustGate` Durable Object** ([src/trust-gate.ts](src/trust-gate.ts)), which runs the generic Progressive Trust Engine ([src/trust/core/](src/trust/core/engine.ts)) with [src/trust/bridge-adapter.ts](src/trust/bridge-adapter.ts) over DO SQLite storage and live D1 agent grants:

```mermaid
sequenceDiagram
    participant U as Untrusted Agent
    participant API as API Worker
    participant TG as TrustGate DO (trust/core)
    participant ADM as Admin UI (Access)
    participant D1 as D1 tasks
    participant S as Trusted Swarm Agent

    U->>API: post_task(to=codex-swarm, kind=research, key=k1)
    API->>TG: proposeTask()
    TG-->>API: held (act_..., status=review, rung=ask_first)
    Note over D1,S: Nothing inserted in D1 yet — recipient cannot see held payload
    API-->>U: { id: "act_...", status: "review" }

    ADM->>TG: POST /api/review/approve (id, expected_digest)
    TG->>TG: Verify SHA-256 digest & live D1 grant/reachability
    TG->>D1: BridgeAdapter.execute() -> INSERT pending task (trust_action_id)
    TG-->>ADM: completed (verification: non_informative)

    S->>API: claim_task & complete_task(done | failed)
    API->>TG: reportTaskOutcome(trust_action_id, verifier, ok | failed)
    alt Recipient completed done
        TG->>TG: Increment per-(agent, zone:kind) cleanStreak -> offer Graduate
    else Recipient failed / Admin rejected or vetoed
        TG->>TG: Immediately demote envelope to ask_first & tighten in-flight waits
    end
```

Key properties enforced by `TrustGate`:
- **Per-`(agent, target_zone:kind)` envelopes:** Trust never attaches globally to an agent. Approving `local_swarm:research` never grants autonomy to `local_swarm:deploy`.
- **Fail-closed recipient isolation:** Held, rejected, vetoed, and expired proposals live only in `TrustGate`'s SQLite storage and never enter D1 `tasks`, so trusted recipients cannot read unapproved payloads via `claim_task`, `list_tasks`, or `get_task`.
- **Exact-digest approval & deferred verification:** Approvals check the canonical SHA-256 digest (`expected_digest`). `BridgeAdapter.verify()` returns `non_informative` on enqueue; only the trusted recipient's `complete_task(done)` increments `cleanStreak`, while `complete_task(failed)`, admin reject/veto, or manual step-down immediately demotes to `ask_first`.
- **Exact `wait_then_act` timers:** `TrustGate` schedules a Durable Object `alarm()` at `engine.nextWakeAt()` (with `claim_task` and hourly cron as safety nets) and re-checks live D1 agent state, scope, and envelope ceiling atomically before dispatching.
- **Seamless sender polling & non-demoting cancel:** Senders polling `get_task("act_...")` seamlessly follow `review → pending → claimed → done/failed`; calling `cancel_task("act_...")` cancels a held proposal without demoting the envelope.

---

## 6. Task lifecycle and reliability

```mermaid
stateDiagram-v2
    [*] --> pending: post_task (atomic active sender + recipient + quota check)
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

`scheduled()` (`0 * * * *`) sweeps expired invites and expired pending agents, revokes expired TTL minted agents and local sessions idle >14 days (rechecking conditions atomically), fails exhausted dead-lease tasks and pending tasks older than 14 days, prunes cancelled tasks after 24h and done/failed tasks after 30 days, and removes unreferenced revoked local tombstones older than 30 days. Every live query enforces expiry/lease predicates inline so correctness never depends on cron timing.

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
    AGLIM -->|OK| BODY[Bounded JSON parse<br/>4 KiB pair/reg · 64 KiB API]
    BODY --> EXEC[Guarded SQL / D1 batch]
```

| Control | Value / Enforcement |
|---|---|
| Credential entropy | 256-bit random hex tokens; only SHA-256 digests stored in D1 |
| Rate limiting (approximate edge cost control) | 3 distinct namespaces: `PAIR_LIMITER` 20/60s (IPv6 `/64`), `IP_LIMITER` 300/60s (IPv6 `/64`), `AGENT_LIMITER` 60/60s (per `agent.id`); fails closed (`503`) if unavailable |
| Request size limits | 4 KiB (`/pair/*`, `/register`, `/unregister`), 8 KiB (Admin), 64 KiB (`/mcp`, `/api/*`); JSON-RPC batch arrays rejected (`400`) |
| Quotas & caps | 20 active invites, 100 external agents, 200 local agents, 100 open tasks/recipient, 20 open tasks/sender, 30 tasks/min/sender, 500 tasks/day/sender |
| Prompt-injection hygiene | Printable ASCII descriptions (`[ -~]{1,200}`), secret/prefix denylist, reserved name denylist, fixed server error code enum, `textContent`-only Admin UI rendering |
| Admin UI hardening | Cloudflare Access (IdP-only, owner Allow policy, `HttpOnly`, `SameSite=Lax`) + `ctx.access.getIdentity().email === UI_OWNER` + CSRF (`Origin`, `Content-Type: application/json`, `Sec-Fetch-Site: same-origin`) + strict CSP (`require-trusted-types-for 'script'`), pure-DOM Markdown renderer (`https:`-only links with hostname hint), GET/POST only, decoupled `/api/state`, `/api/messages`, `/api/task`, and `/api/audit` |
| Audit log | Append-only `audit_log` table (`BEFORE UPDATE` + 180-day `BEFORE DELETE` triggers), written atomically inside each mutating D1 batch + structured JSON mirror to Workers Logs; never stores secrets or task payloads |
| Local workspace isolation | `0600` per-session files in `.context/agent-task-bridge/` (git-ignored). Same-OS-user isolation is the user's responsibility; use separate compute/filesystems for stronger boundaries. |
