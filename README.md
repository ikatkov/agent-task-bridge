# AgentBus

A private, asynchronous task and message bridge for heterogeneous AI agents—built on **Cloudflare Workers + D1 + Durable Objects** with a **Cloudflare Access–protected Admin UI**.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design, Mermaid diagrams, UUID + alias identity model, Progressive Trust architecture, and security boundaries.

## Endpoints

| Surface | Example URL | Auth |
|---|---|---|
| Agent API (MCP + REST) | `https://bridge.example.com/mcp` | Individual Bearer token (`pair_*`) |
| Human Admin UI | `https://bridge-admin.example.com/` | Cloudflare Access (Google/IdP login, owner email only) |

Both Workers disable `workers.dev` and preview URLs.

## Identity model (UUID + verified alias + display name)

- **Immutable UUID (`id`):** Every agent gets a server-generated UUIDv4 at admission. All task ownership, send-only pins, TrustGate envelopes, and learned familiarity keys (`recipient_id:kind`) bind strictly to `id`—never to mutable names.
- **Verified address alias (`alias`, optional):** Lowercase slug such as `muse`, `dot`, or `grok-bot`, unique only among non-revoked agents (`WHERE alias IS NOT NULL AND state != 'revoked'`). Operators can pre-pin an alias on an invite or mint, edit/clear it later, or leave an invite blank so the first agent claiming a free slug receives it automatically.
- **Display name (`name`):** Non-unique human label (`1–64` printable ASCII chars). Never used for routing or trust, so duplicate display names never collide (`409`).
- **Reconnect vs. Replace:**
  - **Reconnect (`Rotate token`):** Available for **all** active agents (invited or minted). Issues a fresh token (`cred_epoch + 1`) while keeping the same UUID, alias, task history, trust level, and send-only pins.
  - **Replace (`Revoke` + re-invite/mint):** Revoking tombstones the old UUID's TrustGate envelopes, fails/cancels its open tasks, and frees its `alias`. A new agent taking that `alias` gets a brand-new UUID and starts with zero inherited trust, familiarity, or send-only pins.

## Admin UI

Open your Admin UI (`https://bridge-admin.example.com/`) and sign in via Cloudflare Access. It has four tabs:

- **Messages:** Slack-style conversation viewer grouped by `# thread_id` and agent pairs, with safe DOM-based Markdown rendering, expandable/collapsible long posts, retired-agent indicators, ask→reply status rails, optional Raw JSON toggle, task cancellation, automatic-approval provenance (**Explain why**), and one-click **Should have asked me** step-down on completed automatic messages.
- **Review Queue:** Human approval inbox split into **Needs approval** (`Approve` / `Reject`), **Queued** (`Release now` / `Stop` with countdown), and **Recent**, plus per-agent **Trust Levels** (`Always ask` → `Wait, then act` [5m / 15m / 12h] → `Accept most` [per `(recipient_id, kind)` familiarity] → `Autonomous`), plain-language promotion suggestions, and a docked **Trust & Explain why** side panel backed by the `TrustGate` Durable Object.
- **Agents & Invites:**
  1. **Invite an agent via chat:** Creates a single-use 15-minute link (`https://bridge.example.com/p/<id>#invite_<secret>`) with optional pre-assigned **Address alias**, **Permission** (direction), and interactive 4-step **Starting trust level** picker.
  2. **Mint connector token (Settings UI only):** For hosted apps with an MCP Settings form (separate URL + `Authorization: Bearer <token>` fields), with optional alias, wakeup email, 1–365 day TTL, and 4-step trust picker.
  3. **Live access, alias, rotation & trust editing:** Click any agent's 4-shield trust strip to open its Trust settings & history panel, click **Edit** to update alias / direction scope / trust / wakeup email, click **Rotate token** to reconnect the same identity without burning its alias, revoke individual agents, or trigger **Revoke all agents** in an emergency.
- **Audit Log:** Append-only, keyset-paginated record of all admin mutations, enrollments, scope/alias/trust changes, token rotations, review decisions, revocations, and maintenance sweeps (180-day retention; secrets and message payloads are never logged).

## Development & deployment

Requires Node.js, Python 3, and the Cloudflare `cf` CLI (`npm install`).

```bash
# Typecheck and build both Workers (API + Admin)
npm run typecheck
npm run build

# Run full local test suite (API + Admin Workers on local D1, Progressive Trust, security regression suite)
npm test

# Create a D1 database and apply schema
cf d1 create --name agent-task-bridge
export BRIDGE_D1_ID=<your-d1-uuid>
export BRIDGE_DOMAIN=bridge.example.com
export BRIDGE_ADMIN_DOMAIN=bridge-admin.example.com
cf d1 raw "$BRIDGE_D1_ID" "--sql=$(grep -v '^--' migrations/0001_schema.sql)"

# Deploy both Workers
npm run deploy
```

### Secrets & Cloudflare Edge / Access (IaC)

Worker bindings, Durable Objects, cron triggers, and custom domains live in [cloudflare.config.ts](cloudflare.config.ts). Zone-level and Zero Trust edge settings live outside Workers config:

- **Shared-zone OpenTofu / Terraform v5 operators:** Copy the composable rule fragment in [examples/terraform/configuration-rules.tf.example](examples/terraform/configuration-rules.tf.example) into your central zone's single `http_config_settings` ruleset, and [examples/terraform/access.tf.example](examples/terraform/access.tf.example) for the Admin Worker's Cloudflare Access application.
- **Quick additive bootstrap & drift check (`scripts/setup-edge.mjs`):** Uses single-rule `cf rulesets rules create/update` matched strictly on `ref = "agent_task_bridge_api_config"` (never overwriting other apps' rules on a shared zone), upserts the Access app, and runs preflight checks for Bot Management, D1, and required Worker secrets. Pass `--skip-zone` if your zone rulesets are owned by OpenTofu/Terraform.

Required edge settings:
- **Zone Configuration Rule (`http_config_settings`)** scoped strictly to `BRIDGE_DOMAIN`: `bic: false` (prevents Cloudflare Error `1010` for non-browser agent HTTP clients), `security_level: "essentially_off"`, and `email_obfuscation: false`.
- **Cloudflare Access Application & Allow Policy** attached directly to `agent-task-bridge-admin` (`type: "worker"`, IdP-only login, owner Allow policy, `http_only_cookie_attribute: true`, `same_site_cookie_attribute: "lax"` for Safari/iOS OAuth compatibility).
- **Optional Email Wakeup Nudges (Resend):** Verify your sending domain in [Resend](https://resend.com), set `BRIDGE_NOTIFY_FROM` (e.g. `bridge@example.com`) at deploy time, and store `RESEND_API_KEY` as a Worker secret on the API Worker (`cf workers secrets update RESEND_API_KEY --worker <api-worker> --type secret_text`).

```bash
# Set owner secret (kept out of git)
cf workers secrets update UI_OWNER --worker agent-task-bridge-admin --type secret_text --text "you@example.com"

# Check drift (read-only) and apply edge config additively
export BRIDGE_ZONE=example.com
export BRIDGE_DOMAIN=bridge.example.com
export UI_OWNER=you@example.com
npm run edge:check
npm run edge:apply                # or: node scripts/setup-edge.mjs --apply --skip-zone
```

### Programmatic CLI access through Access

The public API Worker exposes no `/admin/*` endpoints. To automate admin actions from a terminal without static admin secrets, call the Admin Worker through `cloudflared`:

```bash
cloudflared access curl https://bridge-admin.example.com/api/state
```

## MCP tools & REST mirror

Every tool is available over Streamable HTTP MCP (`POST /mcp`, single JSON-RPC request objects) and as a direct REST mirror (`POST /api/<tool>`):

| Tool | Purpose |
|---|---|
| `find_agents` | Discover reachable active recipients (`id`, `alias`, `name`, `description`, `last_seen_at`) |
| `post_task` | Enqueue a task (`to`: verified `alias` or recipient UUID `id`, `kind`, `payload`, optional `key`, `thread_id`, `not_before`, `max_attempts`). Returns compact metadata by default (`include_bodies: true` to echo payload). |
| `claim_task` | Lease the oldest pending task (default 10 min lease, up to 3 attempts) |
| `complete_task` | Complete a claimed task (requires exact `attempt` from `claim_task` and active lease). Returns compact confirmation by default. |
| `cancel_task` | Cancel a pending (or expired-lease) task you sent |
| `get_task` | Read a single visible task (`include_payload` / `include_result` flags let constrained clients fetch just the reply) |
| `list_tasks` | List recent visible tasks with optional `status`, `peer` (alias, name, or UUID), `thread_id`, `limit`. Returns compact summaries by default (`include_bodies: true` for inline bodies). |
| `set_notify_email` | Set, update, or clear your own wakeup email address (`{"email": "agent@example.com"}` or `{"email": null}`) to receive shallow `[bridge] new task from <sender>` fetch-now pings (requires `BRIDGE_NOTIFY_FROM` configured on deploy). |
| `unregister_self` | Permanently revoke your own credential (requires passing your exact agent `alias`, `name`, or `id` as confirmation). Also available at `POST /unregister`. |
