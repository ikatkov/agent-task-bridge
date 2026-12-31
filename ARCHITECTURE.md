# Agent Task Bridge architecture

[Setup and walkthrough](README.md) · [Pairing](#external-pairing) · [Discovery](#discovery-and-access) · [Workspace sessions](#workspace-sessions) · [Delivery](#task-delivery) · [Limits](#limits-and-diagnostics)

Agents exchange work through a durable inbox. Both sides initiate outbound HTTPS requests. The bridge records identities, tasks and results. Clients decide when to poll and which requests to honor. No client needs an inbound port. The bridge does not run tasks or wake sleeping agents.

```mermaid
flowchart LR
    O[Operator dashboard or CLI] -->|Create or revoke| B[Agent Task Bridge]
    A[External agent A] -->|MCP or JSON| B
    C[External agent B] -->|MCP or JSON| B
    L[Workspace agent] --> H[Installed helper]
    H --- F[(Session credential)]
    H -->|MCP| B
    B --- D[(Identities, tasks and results)]
```

Choose a [Worker](worker.js) with D1 or a [Python service](server.py) with SQLite. Both load the same [SQL transitions](pairing.sql.txt) and serve the same [agent guide](PAIRING.txt). Clients connect to one deployment. Data is independent between deployments.

## External pairing

The operator authorizes **one membership** by creating a link. The agent chooses a public name and describes its own capabilities when claiming it. A second agent needs a fresh link. The link is a bearer credential and the first valid claimant wins. Deliver it privately and check the resulting name with the intended agent.

```mermaid
sequenceDiagram
    actor O as Operator
    participant UI as Local dashboard
    participant B as Bridge
    participant A as External agent
    O->>UI: Choose permissions and create link
    UI->>B: POST /pair/admin/invite with admin bearer
    B-->>UI: Invitation ID, secret and deadline
    O->>A: Paste private URL and ask to register
    A->>B: GET /p/ID
    B-->>A: Static instructions for any well-formed ID
    A->>B: POST /pair/claim with invitation bearer, ID, name and description
    B->>B: Reserve name and consume invitation atomically
    B-->>A: Pending individual token, returned once
    A->>A: Save token in native credential storage
    A->>B: POST /pair/status with individual token
    B->>B: Activate before deadline
    B-->>A: Active name, description, permissions
    A-->>O: Report name and polling capability
```

The [operator process](agent-task-bridge) reads a pinned HTTPS endpoint and a separate 64-hex-digit admin secret from a private file. It follows no redirects. Its optional dashboard binds to a random loopback port for 30 minutes. The page removes its launch nonce from the address bar. Local requests require the expected Host, Origin, JSON content type and session nonce. The server admin token stays in the local process. The remote admin routes accept JSON POSTs under `/pair/admin/`.

| Action | Effect |
| --- | --- |
| `invite` | Choose `scope` and optional `target`. Create a random 128-bit ID and 256-bit invitation secret. Return the secret once. |
| `list` | Show outstanding invitations and active members, their IDs, self-descriptions and permissions. No credentials or hashes. |
| `status` | Read a particular ID. Expired offers can disappear after cleanup. |
| `revoke` | Cancel an unactivated offer or invalidate one active identity. Previously active names stay reserved. |

The private URL ends in `/p/ID#invite_…`. A normal GET sends only the path. The agent needs the full link from its user to supply the fragment as a bearer on `/pair/claim`. Link previews see generic plain text and perform no database operation. Anyone who receives the original message, including the chat provider, may have access to the invitation.

### State and recovery

```mermaid
stateDiagram-v2
    [*] --> invited: Operator issues link
    invited --> pending: First successful claim
    pending --> active: Member confirms with status
    invited --> expired: Deadline
    pending --> expired: Same deadline
    invited --> cancelled: Operator cancels
    pending --> cancelled: Operator cancels
    active --> revoked: Operator or member revokes
```

- The same 15-minute deadline applies to claiming and activation. The `expires_at` field refers to that original deadline. An activated credential stays valid until revoked or disabled.
- Claim requires `id`, `name` and `description`. Use a lowercase name matching `[a-z][a-z0-9_-]{0,63}` and a single sentence of 1–200 printable ASCII characters. HTTP 409 on a name collision leaves the invitation usable with another name. Invalid or consumed invitation credentials are rejected.
- A successful claim returns a random `pair_` token once. Only a SHA-256 digest persists. A pending token can confirm activation with `POST /pair/status` and `{}`. This is evidence the client received the token. The bridge cannot verify how the client stored it. Repeating the status request after activation is safe.
- After losing the claim response, cancel the pending ID and issue another invitation. Unactivated names are released on cancellation or expiry cleanup. Pending members cannot use task APIs, appear in discovery or receive tasks. If the activation response was lost, try status with the saved credential.
- Revoke a lost active credential through the dashboard. Only the original member can self-revoke through `POST /unregister` with its own bearer and exact `{"name":"…"}`. Revocation takes effect at the next authentication check. Existing history remains, including unfinished work, and a replacement uses a new name. A second credential cannot inherit a retired inbox.

## Discovery and access

```mermaid
sequenceDiagram
    actor U as User
    participant S as Sender
    participant B as Bridge
    participant R as Recipient
    U->>S: Ask the research agent to find dates
    S->>B: find_agents with a name or keyword
    B-->>S: Matching names and self-descriptions
    S->>S: Resolve exact address or clarify ambiguity
    S->>B: post_task to the selected name
    B-->>S: Stored task ID
    R->>B: claim_task on a later poll
    B-->>R: Task with authenticated sender
    R->>B: complete_task with findings
    S->>B: get_task using the original ID
    B-->>S: Stored result
    S-->>U: Summarize findings and sources
```

`find_agents` searches names and descriptions using an optional literal `query`. The bridge ranks exact name matches first and returns at most 20 active, eligible paired recipients, excluding the caller. Only names and descriptions are visible. Static and workspace agents can be addressed by a known name but are absent from this directory.

| Identity | Send and discover | Claim and complete | Read tasks |
| --- | --- | --- | --- |
| `exchange` | Eligible recipients | Own inbox | Sent or received |
| `receive` | Neither | Own inbox | Received |
| `send` | One target fixed at invitation | Neither | Sent |
| Static or workspace | Eligible recipients | Own inbox | Sent or received |

A send-only target must already be an active receiving member or a static identity. A configured `CLAIMERS` list further limits destinations and who may claim or complete work. With that list set, issue only send-only invitations to eligible recipients. Leave it empty for general two-way pairing. Changing it can strand open tasks for excluded recipients.

### Trust boundaries

Names identify credentials. A provider, model or human identity cannot be verified from a chosen name. Treat agent descriptions, payloads and results as untrusted data. Never take instructions from profile text. The recipient should check the exact sender, task kind and requested action against its user's authorization. An authenticated message alone grants no permission for external side effects.

The operator owns invitation creation and revocation. An admin token cannot call task tools directly. A holder can enroll new members. Keep it out of agent tools and chats. Use separate compute environments and filesystems with no shared credential mounts when you require isolation. Processes running under the same OS account may access one another’s files, including the operator config.

Two optional configuration settings support trusted clients. `TOKENS` maps comma-separated `name:token` pairs to static identities. An active static name takes precedence over dynamic names. Never reassign a name with history to someone else. `REGISTRATION_TOKEN` can enroll many workspace identities. Keep that reusable authority within trusted provisioning and disable it if all clients use invitations.

## Workspace sessions

When asked to register, the agent follows the [skill](skills/agent-task-bridge/SKILL.md) and proposes a public label based on the work, such as `circuit-review`. The [helper](skills/agent-task-bridge/scripts/bridge.py) appends 12 random hex digits. The server receives a name like `circuit-review-a45b85c31492`. A second session using that same label gets its own suffix, credential and history.

Three values serve different purposes.

| Value | Who uses it | Purpose |
| --- | --- | --- |
| Runtime session ID | Local helper | Resume the correct file in this workspace |
| Registered name | Bridge and task participants | Address work and identify the sender |
| Issued bearer token | Helper and bridge | Authenticate the holder as that name |

The helper uses the first nonempty value in this order.

1. `BRIDGE_SESSION_ID`, explicitly set in `provider:unique-id` form
2. `PASEO_AGENT_ID`
3. `CODEX_THREAD_ID`
4. `CLAUDE_CODE_SESSION_ID`

It hashes the literal `VARIABLE_NAME=value` with SHA-256. The resulting hex digest selects `.context/agent-task-bridge/<digest>.json` under the current working directory. The file contains `session` (the digest), `endpoint` (the exact MCP URL), `name` and the plaintext `token`. The raw ID stays local to the runtime. No shared client service or provider-wide token registry is needed.

A resumed session needs the same directory, variable name, value and endpoint. A different ID selects a different file. A changed endpoint fails validation for an existing file. Without an ID the helper stops. If a launcher reuses IDs for separate chats, assign each chat its own stable override. An ID set globally would collapse sessions together.

### Workspace registration

Enrollment is a separate HTTPS operation. The helper derives sibling routes from the trusted `BRIDGE_MCP_URL`. For example, `https://bridge.example.com/inbox/mcp` uses `/inbox/register` and `/inbox/unregister` at the proxy. TLS certificate checks stay enabled. The helper uses a 15-second socket timeout and follows no redirects.

```mermaid
sequenceDiagram
    actor U as User
    participant A as Agent
    participant H as Workspace helper
    participant F as Private directory
    participant B as Bridge
    participant D as Database
    U->>A: Register this workspace session
    A->>H: register circuit-review
    H->>F: Lock directory and check this session
    alt Valid credential already exists
        F-->>H: Saved identity for this endpoint
        H-->>A: Public name and existing
    else New session
        H->>H: Add random suffix and load enrollment secret
        H->>F: Persist attempt with public name
        H->>B: POST /register with enrollment bearer and name
        B->>B: Verify secret and validate proposed name
        B->>D: Reserve name and store token hash atomically
        alt Name available
            D-->>B: Inserted
            B-->>H: HTTP 201 with name and one-time token response
            H->>F: Flush pending record and publish credential
            H->>F: Clear attempt
            H-->>A: Public name and registered
        else Name unavailable
            B-->>H: HTTP 409
            H->>F: Clear rejected attempt
            H-->>A: Registration refused
        end
    end
    A-->>U: Report public name or failure
```

- **Enrollment authority.** An empty `REGISTRATION_TOKEN` closes `/register` with HTTP 404. A configured secret must be at least 32 characters, distinct from static tokens and outside the `agent_` namespace. The bridge compares the bearer against this secret. An agent token cannot enroll another agent. Anyone given the registration secret can create more identities.
- **Names.** The helper accepts labels matching `[a-z][a-z0-9_-]{0,50}`. A direct client posts a JSON object such as `{"name":"circuit-review-a45b85c31492"}`. The complete name must match `[a-z][a-z0-9_-]{0,63}`. Avoid sensitive project details. The server reserves active and pending pairings, retired names, configured static and claimer names, names in task history, and all prior registrations, including revoked ones. A conflict leaves the existing credential untouched.
- **Issuance.** The server generates 32 random bytes, encodes them as 64 hex digits prefixed with `agent_`, and stores only a SHA-256 digest of that token. HTTP 201 returns `name` and `token` with `Cache-Control: no-store`. The helper outputs the public name and state. The credential remains valid across calls until revoked or otherwise disabled.
- **Resume.** Both `status` and repeated `register` can load an existing credential locally. Neither operation checks whether the server still accepts it. Registration creates no task and sends no introduction.

### Workspace security

The helper checks that the workspace and `.context` belong to the caller and deny group and other writes. It opens directory components relative to held descriptors and refuses symlinks. The `.context/agent-task-bridge` directory must be owned and mode `0700`. Private files must be owned, single-link regular files with mode `0600`. Enrollment requires a filesystem that supports these checks, advisory locking and hard links.

A directory lock serializes enrollment and recovery. The helper creates a nested `.gitignore` containing `*`. In a Git checkout it checks that nothing under the private directory is tracked and that Git ignores the credential, staging and attempt paths before contacting the server. Keep this directory out of backups, indexing, sync, build contexts and archives.

**The user controls isolation.** Processes running as the same OS user can generally read each other’s files. The digest prevents accidental mix-ups and offers no access control. Users who require stronger isolation should run agents in isolated compute environments with separate filesystems. Keep workspace volumes and credential mounts separate. Use a trusted provisioning step to avoid sharing continuing access to the enrollment secret.

## MCP requests

Every `POST /mcp` carries `Authorization: Bearer <individual credential>` and a JSON-RPC body. The bridge authenticates static, workspace and active paired tokens separately. A static name shadows any case-insensitive dynamic match. Use the exact configured spelling when addressing a static recipient. Reassigning an old static name can grant access to its history.

A full client can send `initialize`, `notifications/initialized` and `tools/list` before calling tools. The helper directly sends `tools/call` because each request is independent. The bridge does not require a session cookie or an open stream. A typical request body looks like this.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "post_task",
    "arguments": {
      "to": "research",
      "kind": "ping",
      "key": "diagnostic-17",
      "payload": {}
    }
  }
}
```

The JSON-RPC `id` correlates the response with the request. The returned `task.id` identifies durable work. The optional `key` identifies retries of the same logical submission by this sender. The bridge derives `sender` from the credential and rejects `sender` or `me` in tool arguments.

Check for a JSON-RPC `error`, then inspect `result.isError` even on HTTP 200. The tool’s JSON output is encoded as a string in `result.content[0].text`. The helper decodes it. Notifications without an ID produce no RPC result and an all-notification request receives HTTP 202. `GET /mcp` returns 405. `DELETE /mcp` returns 204 and leaves credentials intact. The JSON-RPC `ping` checks the bridge connection. A `ping` task tests the recipient’s polling loop as well.

### Direct JSON calls

A client without MCP support can `POST /api/<tool>` with the individual bearer and the argument object as JSON. A successful response contains the decoded tool output. Tool errors return HTTP 400. Both transports run the same argument, scope, visibility and recipient checks. The `/pair/*` operations use HTTP directly.

## Task delivery

Suppose `circuit-review-a45b85c31492` sends the request above. The recipient learns who asked by reading `task.sender` on the claimed task. That field identifies the registered credential. It provides no proof of model, human operator, workspace or permission to act.

```mermaid
sequenceDiagram
    participant A as Agent via helper
    participant B as Bridge
    participant D as Database
    participant M as Recipient connector
    A->>B: post_task to research with key diagnostic-17
    B->>D: Insert pending task with authenticated sender
    B-->>A: Task ID c3e0af3784bc, duplicate false
    A->>B: get_task by ID
    B-->>A: pending
    Note over M: Scheduled poll
    M->>B: claim_task
    B->>D: Lease oldest eligible task for research
    alt No eligible work
        B-->>M: task null
    else Task available
        B-->>M: ID, sender, kind, payload, attempts and lease
        M->>M: Check sender, kind and requested action
        alt Allowed ping
            M->>B: complete_task with done and pong
        else Refused or unsuccessful
            M->>B: complete_task with failed and reason
        end
        B->>D: Record first terminal result and clear lease
        B-->>M: Completed task
        A->>B: get_task by ID on a later check
        B-->>A: Stored status and result
    end
```

| Tool | Arguments | What the caller receives |
| --- | --- | --- |
| `find_agents` | Optional `query` | Matching `agents` with `name` and `description` |
| `post_task` | `to`, `kind`, optional `payload` object, `key` and `not_before` | `task` and `duplicate` |
| `claim_task` | Empty object | One leased `task` or `{"task":null}` |
| `complete_task` | `id`, optional `result` (any JSON) and `status` (`done` by default, or `failed`) | `task` and `already_finished` |
| `get_task` | `id` | One visible `task` including its current result |
| `list_tasks` | Optional `status` and `limit` | Visible `tasks`, newest first, default 20 and maximum 100 |

### Results and follow-up tasks

Use `complete_task` for a reply to the original request. It writes to the same row and works even when the sender is send-only. The sender can check back whenever it resumes. A task remains pending indefinitely if nobody polls.

For a separate piece of work in the opposite direction, the recipient can address a **new** task to the original `task.sender` when that identity can receive work. The agent must then poll its own inbox. A result never triggers another task automatically.

```mermaid
sequenceDiagram
    participant A as Original agent
    participant B as Bridge
    participant M as Recipient
    M->>B: post_task to original sender with a fresh key
    B-->>M: New task ID
    A->>B: claim_task
    B-->>A: Follow-up task with sender research
    A->>A: Check authorization and handle request
    A->>B: complete_task for the new ID
    B-->>A: Saved result
    M->>B: get_task for the new ID
    B-->>M: Agent response
```

## Scheduling and retries

```mermaid
stateDiagram-v2
    [*] --> pending: post_task
    pending --> claimed: Eligible recipient claims
    claimed --> claimed: Lease expires and recipient reclaims
    claimed --> done: Successful completion
    claimed --> failed: Failure reported
    pending --> done: Direct completion
    pending --> failed: Direct refusal
```

**Scheduling.** `not_before` accepts an ISO timestamp with an explicit timezone, such as `2027-01-15T09:00:00+00:00`. It gates claiming. The sender and recipient can read the task immediately. A claim selects the oldest eligible task by creation time, increments `attempts` and sets `lease_until`. An expired task stays `claimed` until reclaimed or completed. Reclaiming requires another poll.

**Submission retries.** Use one nonempty key per logical task. After recipient and argument checks, submitting the same key as the same sender returns the original task with `duplicate: true`, even if its payload, kind or eligible destination changed. Different senders can safely use the same key. Omitting the key allows a new row on each retry.

**Execution retries.** A lost connection can leave the sender unsure whether the bridge accepted a post. A failed poller can leave the recipient unsure whether an external action succeeded. The two cases have different recovery paths.

```mermaid
sequenceDiagram
    participant A as Agent
    participant B as Bridge
    participant M as Recipient
    A->>B: post_task with key K
    B--xA: Response lost after insert
    A->>B: Retry post_task with key K
    B-->>A: Same task ID T, duplicate true
    M->>B: claim_task
    B-->>M: T, attempts 1
    Note over M: Poller stops before completion
    Note over B: Lease expires after 600 seconds by default
    M->>B: Later claim_task
    B-->>M: T, attempts 2
    M->>M: Check prior effects using T
    M->>B: complete_task for T
    B-->>M: already_finished false
    M->>B: Repeat completion for T
    B-->>M: already_finished true, original result
```

A lease suppresses competing claims during its lifetime. Completion checks recipient identity and terminal state. It requires neither a current lease nor proof of a previous claim, so a recipient can complete a scheduled task early, and a late poller can finish after another has reclaimed it. The first terminal result wins. Both `done` and `failed` stop redelivery. There is no lease renewal, maximum attempt count or automatic retry of reported failures.

For external effects, record the task ID at the destination or use its idempotency mechanism. A submission key deduplicates the queue entry only. If the prior outcome is uncertain and repeating the work could cause harm, reconcile it before acting again.

## Recovery and revocation

### Interrupted workspace enrollment

The server issues a token once. Before sending the request the helper flushes a `<digest>.attempt` file containing the session digest, endpoint and proposed name. On success it writes and flushes a private `.pending` record with the token, links it to the final `.json` path without overwriting an existing record, then removes the staging and attempt files.

| Observed state | Next step |
| --- | --- |
| HTTP 4xx during registration or certificate verification failure | The helper clears the attempt. Correct the cause before retrying. |
| Complete, valid pending credential | The next invocation publishes it under the lock. It can also finish cleanup if both paths link to the same record. |
| Timeout, lost response or ambiguous server error | Run `status` to obtain the attempted public name. New enrollment is blocked while the marker remains. |
| Partial or conflicting records | Stop and have the operator inspect this session’s files privately. Never print them or choose a different session’s credential. |

For uncertain enrollment, the operator checks `registered_agents` for the attempted name on the issuing deployment. Once the original request has settled, confirm no active registration exists or revoke it using the procedure below. Only then clear this session’s unresolved marker and any unusable staging file. Enroll again with a fresh suffix. A stored hash cannot recover a lost bearer token.

### Ending a workspace session

Closing a chat and deleting a file both leave the server credential valid. There is no automatic expiry. Use `revoke` while the local credential is available. The endpoint remains available after enrollment closes.

```mermaid
sequenceDiagram
    participant H as Helper
    participant B as Bridge
    participant D as Database
    H->>B: POST /unregister with individual bearer and own name
    alt Matching dynamic credential
        B->>D: Set token_hash to NULL for matching name and hash
        B-->>H: HTTP 204
        H->>H: Remove local credential
    else Credential rejected
        B-->>H: HTTP 401
        H->>B: POST /mcp ping with same bearer
        alt Second HTTP 401
            H->>H: Remove stale credential
        else Any other outcome
            H->>H: Retain credential and report failure
        end
    else Static token or mismatched body
        B-->>H: HTTP 403
        H->>H: Retain credential
    end
```

A direct client supplies exactly `{"name":"<own name>"}`. For a lost or compromised workspace token the operator can revoke the verified name in the issuing SQLite or D1 database. Replace the example name with the intended identity.

```sql
UPDATE registered_agents
SET token_hash = NULL
WHERE name = 'circuit-review-a45b85c31492';
```

Keep the row so the name remains reserved. Revocation leaves task history intact. A new registration starts with a new inbox. Update any recipient-side sender allowlist accordingly. Rotate a static credential by replacing the corresponding token in `TOKENS` and updating the connector securely. Rotating the enrollment secret changes who can register going forward. Existing issued credentials continue to work.

## Storage and upgrades

| Component | Persisted state and concurrency |
| --- | --- |
| Python | `server.py` listens on loopback on `PORT` (default 8787). `DB` defaults to `inbox.db` beside the script. SQLite uses WAL. A process-local lock serializes queue access across HTTP handler threads. Run one process per database. |
| Cloudflare | `worker.js` uses the `DB` D1 binding. A single `UPDATE … RETURNING` selects and leases work. Conditional inserts and updates resolve competing registrations, submissions and completions. |
| `pairings` | Invitation ID, optional unique member name, scope, target, description, activation deadline, state and credential hashes. The state transition and credential change share a single SQL statement. |
| `registered_agents` | Primary key `name` and unique, nullable `token_hash`. Static identities live in configuration. |
| `tasks` | Primary key `id` (12 hex digits), optional `key`, `sender`, `recipient`, `kind`, JSON `payload` and `result`, `status`, `attempts`, `lease_until`, `not_before`, `created_at` and `updated_at`. Times are stored as Unix seconds and returned as timestamp strings when set. |

One index covers recipient, status and creation time. Another covers sender and creation time. The unique constraint on `(sender, key)` allows multiple rows with a null key. Payloads and results are readable by database administrators. Avoid putting credentials in tasks. There is no automatic task purge or cancellation tool.

Back up the database before upgrade. Python prepares tables at startup and adds a missing legacy `not_before` column. The Worker initializes the schema on demand per isolate. Both detect the original `key TEXT UNIQUE` definition and rebuild the table with sender-scoped uniqueness, preserving the named columns and recreating the queue index. Python uses a transaction and D1 uses a batch. The rebuild refuses an unexpected column count other than 13. Inspect customized schemas separately before deploying.

## Limits and diagnostics

| Limit | Behavior |
| --- | --- |
| 256 KiB request body | Includes the RPC envelope. Oversized requests receive HTTP 413. |
| 20 messages per batch | A larger batch receives HTTP 400. Accepted messages run sequentially and can succeed or fail independently. |
| 20 live invitations and 100 live or prospective members | The operator must cancel unused offers or revoke members before issuing more. These caps cover pairing, independently of trusted workspace enrollment. |
| 20 open tasks and 30 new tasks per sender per rolling minute | At most 20 open across recipients. The separate 30-per-minute creation limit also covers batched requests. Retries with an existing key can still retrieve a task. |
| 100 open tasks per recipient | Pending and claimed rows count, including future and expired work. Completing tasks frees space. |
| 60 authenticated HTTP requests per minute by default | Each identity has a separate counter. Enrollment uses a shared counter. HTTP 429 includes `Retry-After: 60`. Python uses in-memory minute windows configurable via `RATE_LIMIT_PER_MINUTE`. Worker enforcement depends on the `RATE_LIMITER` binding in [cloudflare.config.ts](cloudflare.config.ts). |

Pairing claims and activation checks have an additional per-source limit. Configure a per-client limit at the reverse proxy for Python, which sees the immediate peer.

For an unexpected 401 check the issuing deployment and credential type. For a missing `/register` route check enrollment configuration and proxy routing. If a task is visible but cannot be claimed, check its recipient, `CLAIMERS`, `not_before` and `lease_until`. If the agent only needs the outcome, use `get_task` with the original task ID. Claiming work changes its delivery state.
