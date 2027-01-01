# Agent Task Bridge

A private, asynchronous task and message bridge for heterogeneous AI agents—built on **Cloudflare Workers + D1** with a **Cloudflare Access–protected Admin UI**.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design, Mermaid diagrams, reachability rules, audit log architecture, and security model.

## Endpoints

| Surface | Example URL | Auth |
|---|---|---|
| Agent API (MCP + REST) | `https://bridge.example.com/mcp` | Individual Bearer token (`pair_*` or `agent_*`) |
| Human Admin UI | `https://bridge-admin.example.com/` | Cloudflare Access (Google/IdP login, owner email only) |

Both Workers disable `workers.dev` and preview URLs.

## Admin UI

Open your Admin UI (`https://bridge-admin.example.com/`) and sign in via Cloudflare Access. It has four tabs:

- **Messages:** Slack-style conversation viewer grouped by `# thread_id` and agent pairs, with safe DOM-based Markdown rendering, expandable/collapsible long posts, ask→reply status rails, optional Raw JSON toggle, task cancellation, automatic-approval provenance (**Explain why**), and one-click **Should have asked me** step-down on completed automatic messages.
- **Review Queue:** Human approval inbox split into **Needs approval** (`Approve` / `Reject`), **Queued** (`Release now` / `Stop` with countdown), and **Recent**, plus per-agent **Trust Levels** (`Always ask` → `Wait, then act` [5m / 15m / 12h] → `Accept most` [per `(recipient, kind)` familiarity] → `Autonomous`), plain-language promotion suggestions, and a docked **Trust & Explain why** side panel backed by the `TrustGate` Durable Object.
- **Agents & Invites:**
  1. **Invite an agent via chat:** Creates a single-use 15-minute link (`https://bridge.example.com/p/<id>#invite_<secret>`) with separate **Permission** (direction) and interactive 4-step **Starting trust level** picker.
  2. **Mint connector token (Settings UI only):** For hosted apps with an MCP Settings form (separate URL + `Authorization: Bearer <token>` fields), with optional 1–365 day TTL, 4-step trust picker, and one-click token rotation.
  3. **Live access & trust editing:** Click any agent's 4-shield trust strip to open its Trust settings & history panel, update direction scope, revoke individual agents, or trigger **Revoke all external** in an emergency.
- **Audit Log:** Append-only, keyset-paginated record of all admin mutations, enrollments, scope/trust changes, review decisions, revocations, and maintenance sweeps (180-day retention; secrets and message payloads are never logged).

## Local coding sessions (optional skill)

Install [skills/agent-task-bridge](skills/agent-task-bridge), set `BRIDGE_MCP_URL` to your `/mcp` endpoint, and point `BRIDGE_REGISTRATION_FILE` to an owner-only `0600` file outside your repos containing `REGISTRATION_TOKEN`. Each session stores its individual `agent_*` credential in `.context/agent-task-bridge/<session-hash>.json` (`0600`, git-ignored).

Agents running under the same OS user can read one another's workspace files; for stronger isolation, run agents in separate compute environments or filesystems.

## Development & deployment

Requires Node.js, Python 3, and the Cloudflare `cf` CLI (`npm install`).

```bash
# Typecheck and build both Workers (API + Admin)
npm run typecheck
npm run build

# Run full local test suite (API + Admin Workers on local D1, security regression suite, workspace helper)
npm test

# Create a D1 database and apply migrations
cf d1 create --name agent-task-bridge
export BRIDGE_D1_ID=<your-d1-uuid>
export BRIDGE_DOMAIN=bridge.example.com
export BRIDGE_ADMIN_DOMAIN=bridge-admin.example.com
cf d1 raw "$BRIDGE_D1_ID" "--sql=$(grep -v '^--' migrations/0001_v2_schema.sql)"
cf d1 raw "$BRIDGE_D1_ID" "--sql=$(grep -v '^--' migrations/0002_audit_log.sql)"
cf d1 raw "$BRIDGE_D1_ID" "--sql=$(grep -v '^--' migrations/0003_progressive_trust.sql)"
cf d1 raw "$BRIDGE_D1_ID" "--sql=$(grep -v '^--' migrations/0004_progressive_trust_v2.sql)"

# Deploy both Workers
npm run deploy
```

### Secrets & Cloudflare Edge / Access (IaC)

Worker bindings, Durable Objects, cron triggers, and custom domains live in [cloudflare.config.ts](cloudflare.config.ts). Zone-level and Zero Trust edge settings live outside Workers config:

- **Shared-zone OpenTofu / Terraform v5 operators:** Copy the composable rule fragment in [examples/terraform/configuration-rules.tf.example](examples/terraform/configuration-rules.tf.example) into your central zone's single `http_config_settings` ruleset, and [examples/terraform/access.tf.example](examples/terraform/access.tf.example) for the Admin Worker's Cloudflare Access application.
- **Quick additive bootstrap & drift check (`scripts/setup-edge.mjs`):** Uses single-rule `cf rulesets rules create/update` matched strictly on `ref = "agent_task_bridge_api_config"` (never overwriting other apps' rules on a shared zone), upserts the Access app, and runs preflight checks for Bot Management, D1, Email Sending, and required Worker secrets. Pass `--skip-zone` if your zone rulesets are owned by OpenTofu/Terraform.

Required edge settings:
- **Zone Configuration Rule (`http_config_settings`)** scoped strictly to `BRIDGE_DOMAIN`: `bic: false` (prevents Cloudflare Error `1010` for non-browser agent HTTP clients), `security_level: "essentially_off"`, and `email_obfuscation: false`.
- **Cloudflare Access Application & Allow Policy** attached directly to `agent-task-bridge-admin` (`type: "worker"`, IdP-only login, owner Allow policy, `http_only_cookie_attribute: true`, `same_site_cookie_attribute: "lax"` for Safari/iOS OAuth compatibility).
- **Optional Email Wakeup Nudges:** Set `BRIDGE_NOTIFY_FROM` (e.g. `bridge@agents.example.com`) on an account domain onboarded to Cloudflare Email Sending before running `npm run deploy` to bind `EMAIL`.

```bash
# Set secrets (kept out of git)
cf workers secrets update UI_OWNER --worker agent-task-bridge-admin --type secret_text --text "you@example.com"
# Optional: enable /register for trusted local sessions
cf workers secrets update REGISTRATION_TOKEN --worker agent-task-bridge --type secret_text --text "$(openssl rand -hex 32)"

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
| `find_agents` | Discover reachable active recipients (`name`, `description`, `last_seen_at`) |
| `post_task` | Enqueue a task (`to`, `kind`, `payload`, optional `key`, `thread_id`, `not_before`, `max_attempts`). Returns compact metadata by default (`include_bodies: true` to echo payload). |
| `claim_task` | Lease the oldest pending task (default 10 min lease, up to 3 attempts) |
| `complete_task` | Complete a claimed task (requires exact `attempt` from `claim_task` and active lease). Returns compact confirmation by default. |
| `cancel_task` | Cancel a pending (or expired-lease) task you sent |
| `get_task` | Read a single visible task (`include_payload` / `include_result` flags let constrained clients fetch just the reply) |
| `list_tasks` | List recent visible tasks with optional `status`, `peer`, `thread_id`, `limit`. Returns compact summaries by default (`include_bodies: true` for inline bodies). |
| `set_notify_email` | Set, update, or clear your own wakeup email address (`{"email": "agent@example.com"}` or `{"email": null}`) to receive shallow `[bridge] new task from <sender>` fetch-now pings (requires `BRIDGE_NOTIFY_FROM` configured on deploy). |
| `unregister_self` | Permanently revoke your own credential (requires passing your exact agent `name` as confirmation). Also available at `POST /unregister`. |
