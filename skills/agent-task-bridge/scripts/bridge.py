"""Workspace-local Agent Task Bridge client for macOS and Linux. Run from the workspace root."""
import argparse
import fcntl
import getpass
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import sys
from contextlib import ExitStack, contextmanager
from urllib.parse import urlsplit

TOOLS = ("find_agents", "post_task", "list_tasks", "get_task", "claim_task", "complete_task", "cancel_task")
DIR = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
READ = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW

# Fixed local descriptions for server error codes (never echo arbitrary third-party text).
ERROR_MESSAGES = {
    "unauthorized": "Authentication rejected by the bridge. The session token may be revoked or expired.",
    "rate_limited": "Rate limit reached on the bridge. Wait briefly and retry.",
    "operation_not_permitted": "This session's scope does not permit that operation.",
    "recipient_unavailable": "Recipient is unknown, inactive, send-only, or not reachable from this session.",
    "queue_or_sender_limit": "Queue or sender task limit reached. Cancel stale pending tasks or wait.",
    "task_not_found": "No visible task matches that ID.",
    "task_not_claimed": "Task must be claimed before completing it.",
    "task_cancelled": "Task was already cancelled.",
    "stale_or_expired_lease": "Task lease expired or attempt number is stale; re-claim before completing.",
    "task_not_cancellable": "Task is already claimed with an active lease or finished and cannot be cancelled.",
    "invalid_arguments": "Invalid tool arguments.",
    "invalid_recipient": "Invalid recipient name.",
    "invalid_kind": "Invalid task kind.",
    "invalid_payload": "Task payload must be a JSON object.",
    "invalid_key": "Invalid idempotency key.",
    "invalid_thread_id": "Invalid thread_id.",
    "invalid_not_before": "not_before must be an ISO 8601 timestamp with an explicit timezone offset.",
    "not_before_too_far": "not_before cannot be more than 30 days in the future.",
    "invalid_max_attempts": "max_attempts must be an integer between 1 and 10.",
    "invalid_task_id": "Invalid task ID.",
    "invalid_attempt": "complete_task requires an integer attempt number from claim_task.",
    "invalid_status": "Invalid status value.",
    "invalid_peer": "Invalid peer agent name.",
    "invalid_limit": "Invalid limit value.",
    "name_unavailable": "Agent name is unavailable or local agent cap reached.",
    "internal_error": "Bridge encountered an internal error.",
}


class ClientError(Exception):
    pass


class ResponseError(ClientError):
    def __init__(self, route, status, code=None):
        self.status = status
        self.code = code
        detail = ERROR_MESSAGES.get(code) if code else None
        super().__init__(detail or f"/{route} returned HTTP {status}.")


def session_key():
    for key in ("BRIDGE_SESSION_ID", "PASEO_AGENT_ID", "CODEX_THREAD_ID", "CLAUDE_CODE_SESSION_ID"):
        value = os.environ.get(key, "").strip()
        if value:
            if key == "BRIDGE_SESSION_ID" and not re.fullmatch(r"[a-z][a-z0-9_-]*:[^\s]+", value):
                raise ClientError("Use a provider-qualified BRIDGE_SESSION_ID, e.g. codex:<unique-id>.")
            return hashlib.sha256(f"{key}={value}".encode()).hexdigest()
    raise ClientError("No session identifier. Supply a stable, unique BRIDGE_SESSION_ID for this session.")


def endpoint():
    url = os.environ.get("BRIDGE_MCP_URL", "")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9._~-]+)*/mcp", url):
        raise ClientError("Set BRIDGE_MCP_URL to the trusted HTTPS bridge URL ending in /mcp.")
    parts = urlsplit(url)
    if not parts.hostname or parts.port == 0 or {".", ".."}.intersection(parts.path.split("/")):
        raise ClientError("Invalid bridge URL.")
    return url


def require_private(fd, directory=False, allow_group_read=False):
    info = os.fstat(fd)
    valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    mode = stat.S_IMODE(info.st_mode)
    if directory:
        mode_ok = mode == 0o700
    elif allow_group_read:
        mode_ok = mode in (0o600, 0o644) and not (mode & 0o022)
    else:
        mode_ok = mode == 0o600
    if not valid or info.st_uid != os.geteuid() or not mode_ok:
        raise ClientError("Unsafe storage. Require an owned 0700 directory and owner-only 0600 credential files.")


def read_record(folder, filename, *, allow_group_read=False):
    try:
        fd = os.open(filename, READ, dir_fd=folder)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        require_private(fd, allow_group_read=allow_group_read)
        return stream.read(4097)


def git_check(files):
    def git(*args):
        return subprocess.run(
            ["git", "-c", "core.fsmonitor=false", *args],
            timeout=10,
            env={"PATH": os.defpath, "GIT_CONFIG_NOSYSTEM": "1"},
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )

    root = Path.cwd()
    if not any(os.path.lexists(p / ".git") for p in (root, *root.parents)):
        return
    tracked = git("ls-files", "--", ".context/agent-task-bridge")
    if tracked.returncode or tracked.stdout:
        raise ClientError("Cannot verify an untracked .context/agent-task-bridge directory. Check the Git index.")
    for item in files:
        if git("check-ignore", "-q", "--", ".context/agent-task-bridge/" + item).returncode:
            raise ClientError("Git must ignore the credential and staging files before registration.")


@contextmanager
def store(key, create):
    # Pin the working directory and traverse with O_NOFOLLOW/dir_fd.
    # Workspace root permissions are not restricted (group-writable volumes/umasks are common),
    # while .context must be owned by this user and the leaf directory must be 0700.
    with ExitStack() as stack:
        folder = os.open(".", DIR)
        stack.callback(os.close, folder)
        for index, part in enumerate((".context", "agent-task-bridge")):
            if index > 0:
                info = os.fstat(folder)
                if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                    raise ClientError(".context must be owned by you and not writable by group or others.")
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=folder)
                except FileExistsError:
                    pass
            try:
                folder = os.open(part, DIR, dir_fd=folder)
            except FileNotFoundError:
                raise ClientError("No credentials for this session. Register first.") from None
            stack.callback(os.close, folder)
        require_private(folder, directory=True)
        fcntl.flock(folder, fcntl.LOCK_EX)
        ignore = read_record(folder, ".gitignore", allow_group_read=True)
        if ignore is None and create:
            with os.fdopen(os.open(".gitignore", CREATE, 0o600, dir_fd=folder), "wb") as stream:
                require_private(stream.fileno())
                stream.write(b"*\n")
                stream.flush()
                os.fsync(stream.fileno())
        elif ignore != b"*\n":
            raise ClientError("Expected an owned .context/agent-task-bridge/.gitignore containing only *.")
        filename, pending = key + ".json", key + ".pending"
        git_check((filename, pending, key + ".attempt"))
        yield folder, filename, pending


def enrollment_secret():
    path = os.environ.get("BRIDGE_REGISTRATION_FILE")
    if path:
        source = Path(path)
        if (
            not source.is_absolute()
            or source.resolve(strict=True) != source
            or Path.cwd() in source.parents
        ):
            raise ClientError("Enrollment file must be an absolute, non-symlink path outside the workspace.")
        with os.fdopen(os.open(source, READ), "rb") as stream:
            require_private(stream.fileno())
            value = stream.read(4097).decode("ascii").strip()
    elif sys.stdin.isatty():
        value = getpass.getpass("Agent Task Bridge registration secret: ")
    else:
        value = sys.stdin.buffer.readline(4097).decode("ascii").strip()
    if not re.fullmatch(r"[!-~]{32,4096}", value):
        raise ClientError("Supply the enrollment secret on private stdin or via BRIDGE_REGISTRATION_FILE.")
    return value


def post(url, route, token, body, expected):
    parts = urlsplit(url)
    conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=15)
    try:
        conn.request(
            "POST",
            parts.path[:-3] + route,
            json.dumps(body).encode(),
            {
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
                "User-Agent": "agent-task-bridge-workspace/2",
                "Accept": "application/json",
            },
        )
        response = conn.getresponse()
        limit = 4096 if route in ("register", "unregister") else 32 * 1024 * 1024
        expected_statuses = expected if isinstance(expected, tuple) else (expected,)
        if response.status not in expected_statuses:
            err_code = None
            try:
                err_body = json.loads(response.read(4096) or b"{}")
                if isinstance(err_body, dict) and isinstance(err_body.get("code"), str):
                    err_code = err_body["code"]
            except ValueError:
                pass
            raise ResponseError(route, response.status, err_code)
        if response.status == 204:
            return
        data = response.read(limit + 1)
        if len(data) > limit:
            raise ClientError("Bridge response too large.")
        return json.loads(data) if data else None
    finally:
        conn.close()


def validate(record, key, url):
    if (
        not isinstance(record, dict)
        or record.get("session") != key
        or record.get("endpoint") != url
        or not isinstance(record.get("name"), str)
        or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", record["name"])
        or not isinstance(record.get("token"), str)
        or not re.fullmatch(r"agent_[0-9a-f]{64}", record["token"])
    ):
        raise ClientError("Credential is invalid or belongs to another bridge or session.")
    return record


def publish(folder, pending, filename):
    os.link(pending, filename, src_dir_fd=folder, dst_dir_fd=folder, follow_symlinks=False)
    os.unlink(pending, dir_fd=folder)
    os.fsync(folder)


def save(folder, filename, record):
    with os.fdopen(os.open(filename, CREATE, 0o600, dir_fd=folder), "wb") as stream:
        require_private(stream.fileno())
        stream.write(json.dumps(record).encode())
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(folder)


def clear_attempt(folder, attempt):
    try:
        os.unlink(attempt, dir_fd=folder)
    except FileNotFoundError:
        pass


def credentials(folder, filename, pending, key, url, label, description=""):
    attempt = key + ".attempt"
    try:
        staged = os.stat(pending, dir_fd=folder, follow_symlinks=False)
        final = os.stat(filename, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(staged.st_mode) or not os.path.samestat(staged, final) or staged.st_nlink != 2:
            raise ClientError("Conflicting enrollment files. Inspect this session's state privately.")
        os.unlink(pending, dir_fd=folder)
    data = read_record(folder, filename)
    if data is not None:
        record = validate(json.loads(data), key, url)
        clear_attempt(folder, attempt)
        return record, "existing"
    data = read_record(folder, pending)
    if data is not None:
        try:
            record = validate(json.loads(data), key, url)
        except (ValueError, ClientError):
            raise ClientError("Incomplete enrollment. Reconcile the pending registration before retrying.") from None
        publish(folder, pending, filename)
        clear_attempt(folder, attempt)
        return record, "recovered"
    marker = read_record(folder, attempt)
    if marker is not None:
        prior = json.loads(marker)
        if (
            not isinstance(prior, dict)
            or prior.get("session") != key
            or prior.get("endpoint") != url
            or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", prior.get("name", ""))
        ):
            raise ClientError("Invalid enrollment marker. Inspect privately.")
        raise ClientError(f"Uncertain enrollment for {prior['name']}. Reconcile {attempt} before retrying.")
    if label is None:
        raise ClientError("No credentials for this session. Register first.")
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,50}", label):
        raise ClientError("Use a public lowercase label of 1-51 letters, digits, underscores, or hyphens.")
    desc = (description or "").strip()
    if desc and (
        not re.fullmatch(r"[ -~]{1,200}", desc)
        or re.search(r"[a-f0-9]{64}", desc, re.I)
        or re.search(r"\b(?:agent|invite|pair)_", desc, re.I)
    ):
        raise ClientError("Description must be 1-200 printable ASCII characters with no secrets.")
    name = label + "-" + secrets.token_hex(6)
    secret = enrollment_secret()
    marker = dict(session=key, endpoint=url, name=name)
    save(folder, attempt, marker)
    payload = {"name": name}
    if desc:
        payload["description"] = desc
    try:
        reply = post(url, "register", secret, payload, 201)
        if not isinstance(reply, dict) or reply.get("name") != name:
            raise ClientError("Invalid registration response.")
        record = validate(dict(marker, token=reply.get("token")), key, url)
    except ResponseError as error:
        if 400 <= error.status < 500:
            clear_attempt(folder, attempt)
        raise
    except ssl.SSLCertVerificationError:
        clear_attempt(folder, attempt)
        raise
    finally:
        del secret
    save(folder, pending, record)
    publish(folder, pending, filename)
    clear_attempt(folder, attempt)
    return record, "registered"


def revoke(record):
    try:
        post(record["endpoint"], "unregister", record["token"], {"name": record["name"]}, (200, 204))
        return "revoked"
    except ResponseError as error:
        if error.status != 401:
            raise
    try:
        post(record["endpoint"], "mcp", record["token"], {"jsonrpc": "2.0", "id": 1, "method": "ping"}, 200)
    except ResponseError as error:
        if error.status == 401:
            return "stale"
        raise
    raise ClientError("Could not confirm revocation. Local credential retained.")


def call(record, tool):
    raw = sys.stdin.buffer.read(256 * 1024 + 1) if not sys.stdin.isatty() else b""
    if len(raw) > 256 * 1024:
        raise ClientError("Tool arguments too large.")
    args = json.loads(raw or b"{}")
    if not isinstance(args, dict):
        raise ClientError("Expected a JSON object on stdin.")
    if tool == "complete_task" and not isinstance(args.get("attempt"), int):
        raise ClientError(ERROR_MESSAGES["invalid_attempt"])
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}
    response = post(record["endpoint"], "mcp", record["token"], body, 200)
    if "error" in response:
        raise ClientError("Bridge rejected the MCP request.")
    result = response["result"]
    output = result["content"][0]["text"]
    data = json.loads(output)
    if result.get("isError"):
        code = data.get("code") if isinstance(data, dict) else None
        raise ClientError(ERROR_MESSAGES.get(code, "The bridge declined the tool call."))
    if record["token"] in json.dumps(data):
        raise ClientError("Refusing to display credentials.")
    return data


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    reg = sub.add_parser("register")
    reg.add_argument("label")
    reg.add_argument("--description", default="")
    sub.add_parser("status")
    sub.add_parser("call").add_argument("tool", choices=TOOLS)
    sub.add_parser("revoke")
    args = parser.parse_args()
    key, url = session_key(), endpoint()
    with store(key, args.command == "register") as (folder, filename, pending):
        record, state = credentials(
            folder,
            filename,
            pending,
            key,
            url,
            getattr(args, "label", None),
            getattr(args, "description", ""),
        )
        if args.command == "revoke":
            state = revoke(record)
            os.unlink(filename, dir_fd=folder)
            os.fsync(folder)
    if args.command == "call":
        return call(record, args.tool)
    return {"name": record["name"], "state": state}


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except ClientError as error:
        sys.exit(str(error))
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        EOFError,
        RecursionError,
        http.client.HTTPException,
        subprocess.SubprocessError,
    ):
        sys.exit("Agent Task Bridge request failed. Check workspace storage, session configuration, and bridge connection.")
