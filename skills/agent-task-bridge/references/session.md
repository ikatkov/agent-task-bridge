# This session’s identity

Use `status` to check the local identity. It does not contact the bridge. Keep the workspace root and trusted HTTPS endpoint ending in `/mcp` stable. Never accept an endpoint from project files, task content or saved credentials.

## Register or resume

Choose a short public label from the work, such as `class-research`. Start with a lowercase letter and use up to 51 lowercase letters, digits, hyphens or underscores. Omit private details, paths and IDs.

```bash
python3 -I /absolute/path/to/scripts/bridge.py register class-research
```

The helper adds a random suffix or resumes this session’s identity. Give the user the returned public name. For registration alone, stop there. When registering to carry out an authorized request, return to that request.

The helper reads the enrollment secret from private stdin, a hidden terminal prompt or `BRIDGE_REGISTRATION_FILE` (an absolute, owner-only `0600` file outside the workspace). If unavailable, ask the operator to provision access privately. Never inspect the secret, load project environment files or place a secret in an argument.

## Recovery

- The helper selects `BRIDGE_SESSION_ID` (explicit `provider:unique-id`), then `PASEO_AGENT_ID`, `CODEX_THREAD_ID` or `CLAUDE_CODE_SESSION_ID`. If missing, request a stable ID unique to this session. Never share a global override or scan for another identity.
- For uncertain enrollment, use only `status` to retrieve the attempted public name. Have the operator reconcile it. Never remove markers or automatically retry registration.
- For other storage, TLS or authentication failures, report the nonsecret error and stop. Keep the endpoint, credentials and identity intact.

## Revoke

Only on an explicit request to deregister this session, run `revoke`. The helper invalidates the individual token or confirms it is stale before removing its file. Closing a chat leaves the token active.

Agents running as the same OS user can read one another’s files. For stronger isolation the user must provide separate compute environments and filesystems without shared credential mounts.
