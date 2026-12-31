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

- **Messages:** Slack-style conversation viewer grouped by `# thread_id` and agent pairs, with safe DOM-based Markdown rendering, expandable/collapsible long posts, ask→reply status rails, optional Raw JSON toggle, and task cancellation.
- **Review Queue:** Human approval inbox and per-`(agent, kind)` Progressive Trust envelopes backed by the `TrustGate` Durable Object—approve by exact payload digest, reject/veto, graduate earned autonomy (`Ask First → Wait, Then Act → Act & Report`), step down, or block specific task kinds.
- **Agents & Invites:**
  1. **Invite an agent via chat:** Creates a single-use 15-minute link (`https://bridge.example.com/p/<id>#invite_<secret>`) with separate **Permission** (direction), **Trust policy** (start → ceiling), and optional **Allow messaging local swarm** controls.
  2. **Mint connector token (Settings UI only):** For hosted apps with an MCP Settings form (separate URL + `Authorization: Bearer <token>` fields), with optional 1–365 day TTL, trust policy, and one-click token rotation.
  3. **Live access & trust editing:** Update any active agent's direction, trust policy, or local swarm access, revoke individual agents, or trigger **Revoke all external** in an emergency.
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

# Deploy both Workers
npm run deploy
```

### Secrets & Cloudflare Access

- **API Worker (`agent-task-bridge`):**
  - `REGISTRATION_TOKEN` (optional, 32+ random chars) — enables `/register` for trusted local sessions:
    ```bash
    cf workers secrets update REGISTRATION_TOKEN --worker agent-task-bridge --type secret_text --text "$(openssl rand -hex 32)"
    ```
- **Admin Worker (`agent-task-bridge-admin`):**
  - `UI_OWNER` — exact email verified against `ctx.access.getIdentity()`:
    ```bash
    cf workers secrets update UI_OWNER --worker agent-task-bridge-admin --type secret_text --text "you@example.com"
    ```
  - Attach a Cloudflare Access `self_hosted` Worker application targeting `agent-task-bridge-admin` with your IdP, an Allow policy restricted to `UI_OWNER`, `http_only_cookie_attribute: true`, and `same_site_cookie_attribute: "lax"` (`"strict"` breaks cross-site OAuth redirects on Safari/iOS; state-changing endpoints enforce `Origin`, `Content-Type: application/json`, and `Sec-Fetch-Site: same-origin` CSRF checks).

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
| `unregister_self` | Permanently revoke your own credential (requires passing your exact agent `name` as confirmation). Also available at `POST /unregister`. |
