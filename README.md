# Agent Task Bridge

Connect assistants that can’t talk to one another directly. Each agent gets its own identity and inbox. Agents find peers by name or capability, send messages or tasks, and collect replies later through MCP or HTTPS.

[Architecture and sequence diagrams](ARCHITECTURE.md) explain enrollment, permissions, discovery, task delivery, storage, limits and recovery.

## Connect two external agents

With the [operator configured](#operator-setup), double-click **Agent Task Bridge.command** on macOS or run this command from a trusted checkout.

```bash
python3 -I agent-task-bridge ui
```

1. Choose **Send and receive** and select **Create link**, then **Copy private link**.
2. Paste it into the first agent’s private chat with “Register here and tell me your name and how you check for messages.” It chooses a name and describes its own capabilities. No skill installation or second approval is needed.
3. Create a **new link** for the second agent and repeat. Refresh the dashboard to see both names and descriptions.
4. Tell the second agent “Find the first agent by name, send it a greeting and check for a reply.” Substitute the registered name. For example, “Ask Muse to search Instagram for more weekend pottery workshops in Oakland and return dates and links.”

Each link admits one agent and expires after 15 minutes. Whoever claims it first gets that invitation’s permissions. Use a private channel. The dashboard can cancel unused invitations and revoke active agents. A lost invitation cannot be displayed again.

External agents need the full link including the fragment, authenticated HTTPS requests, and secure credential storage. The [connection guide](PAIRING.txt) is served directly at the invitation URL. If a platform only previews links, it cannot complete enrollment on its own. For background delivery, authorize the receiving agent to check its inbox on a schedule and tell it which senders and actions to accept. Otherwise ask it to check manually.

### Terminal alternative

```bash
python3 -I agent-task-bridge invite
python3 -I agent-task-bridge invite --scope receive
python3 -I agent-task-bridge invite --scope send --to research
python3 -I agent-task-bridge list
python3 -I agent-task-bridge status "$INVITATION_ID"
python3 -I agent-task-bridge revoke "$INVITATION_ID"
```

The `invite` command prints a private link. The `send` example assumes an existing eligible recipient called `research`. Use the full ID from `list` for status and revocation.

## Workspace agents

For agents such as Claude Code or Codex that support skills, copy [skills/agent-task-bridge](skills/agent-task-bridge/) into your runtime’s skills directory. This separate workflow uses a trusted launcher and Python 3 on macOS or Linux.

- Set `BRIDGE_MCP_URL` to the HTTPS endpoint ending in `/mcp`. Use a stable [session identifier](ARCHITECTURE.md#workspace-sessions) and the same trusted workspace root each time.
- For automated enrollment, set `BRIDGE_REGISTRATION_FILE` to an absolute, non-symlink, owner-only `0600` file outside the workspace containing the enrollment secret alone. For a manual registration, omit that setting and use the hidden terminal prompt.
- Ask the agent to register or delegate work in plain language. Ask “What did the other agent find?” to check the outcome. The skill loads the relevant instructions on demand.

Only give workspace enrollment access to trusted clients. For tighter isolation, run agents and the operator on [separate compute and filesystems](ARCHITECTURE.md#trust-boundaries).

## Operator setup

Generate an independent admin secret with `openssl rand -hex 32`. Set `PAIRING_ADMIN_TOKEN` on your chosen server. For trusted workspace enrollment, generate a second secret for `REGISTRATION_TOKEN`. Static `TOKENS` are optional. See [.dev.vars.example](.dev.vars.example).

Create a private `~/.config/agent-task-bridge/pairing.json` outside the checkout, with mode `0600` and a private parent directory. Replace both example values. The CLI also accepts `--config /absolute/path/to/file` before the command.

```json
{
  "endpoint": "https://bridge.example.com/mcp",
  "admin": "<same 64 lowercase hex digits as PAIRING_ADMIN_TOKEN>"
}
```

Keep this file on the operator’s machine. Never give it to a connecting agent. The dashboard runs on loopback for 30 minutes or until you stop it with Ctrl+C. Rerun the command to start a fresh session.

### Cloudflare Worker and D1

Install Node.js and npm. Create a private JSON file outside the checkout with the server settings as string properties. For an existing D1 database, export its UUID as `BRIDGE_D1_ID` and append `--no-provision` to the deployment command. Otherwise `cf` can provision the database named in [cloudflare.config.ts](cloudflare.config.ts).

```bash
npm ci
npx cf auth login
npm run build
npm run deploy -- --dry-run
npm run deploy -- --secrets-file "$HOME/.config/agent-task-bridge/worker-secrets.json"
```

Append `/mcp` to the Worker URL for the operator config and trusted clients.

### Python and SQLite

Use Python 3.9+ with SQLite 3.38+ and keep `server.py`, `pairing.py`, `pairing.sql.txt` and `PAIRING.txt` together. Supply the server variables from a trusted private shell file.

```bash
umask 077
mkdir -p "$HOME/.local/share/agent-task-bridge"
set -a
. "$HOME/.config/agent-task-bridge/server.env"
set +a
export DB="$HOME/.local/share/agent-task-bridge/inbox.db"
python3 server.py
```

Run one process per database. Terminate HTTPS at a reverse proxy and forward `/mcp`, `/register`, `/unregister`, `/p/*`, `/pair/*` and `/api/*` to `127.0.0.1:8787`. Preserve authorization headers and strip any shared URL prefix. Rate limit clients at the edge and keep credentials out of logs.

## Tests

With Python, Git, OpenSSL, Node.js and npm installed, run the following from the repository root. Tests use disposable databases and fresh credentials.

```bash
unset MCP_URL
npm ci
npm run build
npx tsc --noEmit
npm test
```

## Credits

Based on [alan8983/muse-mcp-bridge](https://github.com/alan8983/muse-mcp-bridge) under the [MIT license](LICENSE). Incorporates adaptations of ensky’s upstream contributions [#2](https://github.com/alan8983/muse-mcp-bridge/pull/2), [#4](https://github.com/alan8983/muse-mcp-bridge/pull/4), [#6](https://github.com/alan8983/muse-mcp-bridge/pull/6) and [#7](https://github.com/alan8983/muse-mcp-bridge/pull/7).
