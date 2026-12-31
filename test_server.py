"""Run python3 test_server.py [--worker] against an isolated, disposable inbox."""
import hashlib, json, os, secrets, shutil, socket, sqlite3, subprocess, sys, tempfile, time
import urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKER = "--worker" in sys.argv
URL = os.environ.get("MCP_URL")
ADMIN = secrets.token_hex(32)
if URL:
    static = dict(pair.split(":", 1) for pair in os.environ["TOKENS"].split(","))
    C, M, R = static["writer"], static["research"], os.environ["REGISTRATION_TOKEN"]
else:
    C, M, R = (secrets.token_hex(32) for _ in range(3))


def worker_project(root):
    for f in ("worker.js", "pairing.js", "PAIRING.txt", "pairing.sql.txt", "cloudflare.config.ts", "package.json"):
        shutil.copyfile(HERE / f, root / f)
    if not (root / "node_modules").exists():
        (root / "node_modules").symlink_to(HERE / "node_modules", target_is_directory=True)


@contextmanager
def server(root, **overrides):
    global URL
    if URL:
        yield
        return
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = str(sock.getsockname()[1])
    URL = f"http://127.0.0.1:{port}/mcp"
    settings = dict(PAIRING_ADMIN_TOKEN="", TOKENS=f"writer:{C},research:{M}", REGISTRATION_TOKEN=R, CLAIMERS="",
                    LEASE_SECONDS="1", RATE_LIMIT_PER_MINUTE="60")
    settings.update(overrides)
    env = os.environ.copy()
    if WORKER:
        worker_project(root)
        (root / ".dev.vars").write_text("".join(f"{k}={v}\n" for k, v in settings.items()))
        env.pop("BRIDGE_D1_ID", None)
        env["WRANGLER_SEND_METRICS"] = "false"
        cmd = [HERE / "node_modules/.bin/cf", "dev", "--", "--local", "--port", port, "--ip", "127.0.0.1"]
    else:
        env.update(settings, PORT=port, DB=str(root / "test.db"))
        cmd = [sys.executable, HERE / "server.py"]
    # cf dev reports normal SIGTERM shutdown as a cancellation. Keep diagnostics for failures.
    with tempfile.TemporaryFile(mode="w+") as log, subprocess.Popen(
            cmd, env=env, cwd=root, stdout=log, stderr=subprocess.STDOUT) as proc:
        try:
            for _ in range(150):
                assert proc.poll() is None, "server exited during startup"
                try:
                    if raw({}, None)[0] == 401:
                        break
                except urllib.error.URLError:
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError("server not ready")
            yield
        except Exception:
            log.seek(0)
            print(log.read()[-1800:], file=sys.stderr)
            raise
        finally:
            proc.terminate()
            URL = None


def raw(body, token, path="mcp"):
    url = URL.rsplit("/", 1)[0] + "/" + path
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json",
                                                                 "User-Agent": "agent-task-bridge-tests/1"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            if path == "register" or path.startswith("pair/"):
                assert r.headers["Cache-Control"] == "no-store"
            data = r.read()
            return r.status, json.loads(data) if data else None
    except urllib.error.HTTPError as e:
        return e.code, None


def call(token, name, **args):
    s, r = raw({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}, token)
    assert s == 200, (name, s)
    res = r["result"]
    return json.loads(res["content"][0]["text"]), res["isError"]


def check_tasks():
    assert raw({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, None)[0] == 401
    assert raw({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, "wrong")[0] == 401
    s, r = raw({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}, M)
    assert "'research'" in r["result"]["instructions"]
    assert raw({"jsonrpc": "2.0", "method": "notifications/initialized"}, M)[0] == 202

    # post with idempotency key; repost returns same task
    a, _ = call(C, "post_task", to="research", kind="fb_post", payload={"file": "x.md"}, key="k1")
    b, _ = call(C, "post_task", to="research", kind="fb_post", payload={"file": "x.md"}, key="k1")
    tid = a["task"]["id"]
    assert not a["duplicate"] and b["duplicate"] and b["task"]["id"] == tid
    assert call(C, "post_task", to="nobody", kind="x")[1] is True

    # writer can't claim research's task; research can
    assert call(C, "claim_task")[0]["task"] is None
    t, _ = call(M, "claim_task")
    assert t["task"]["id"] == tid and t["task"]["payload"] == {"file": "x.md"}
    assert call(M, "claim_task")[0]["task"] is None          # leased
    time.sleep(1.2)
    t, _ = call(M, "claim_task")                              # lease expired -> redelivered
    assert t["task"]["id"] == tid and t["task"]["attempts"] == 2

    # complete is idempotent and only by recipient
    assert call(C, "complete_task", id=tid, result="x")[1] is True
    d, _ = call(M, "complete_task", id=tid, result={"url": "https://fb/1"})
    d2, _ = call(M, "complete_task", id=tid, result={"url": "other"})
    assert not d["already_finished"] and d2["already_finished"] and d2["task"]["result"] == {"url": "https://fb/1"}
    time.sleep(1.2)
    assert call(M, "claim_task")[0]["task"] is None          # done tasks never redelivered

    # not_before hides a task until its time; naive times are rejected
    assert call(C, "post_task", to="research", kind="x", not_before="2026-12-10")[1] is True
    f, _ = call(C, "post_task", to="research", kind="later", not_before="2099-01-01T00:00:00+08:00")
    assert f["task"]["not_before"]
    assert call(M, "claim_task")[0]["task"] is None
    call(C, "post_task", to="research", kind="now", not_before="2000-01-01T00:00:00+00:00")
    current = call(M, "claim_task")[0]["task"]
    assert current["kind"] == "now"
    call(M, "complete_task", id=current["id"])

    g, _ = call(C, "get_task", id=tid)
    assert g["task"]["status"] == "done"
    assert len(call(C, "list_tasks", status="done")[0]["tasks"]) == 2
    assert len(call(C, "list_tasks", status="pending")[0]["tasks"]) == 1   # only "later"
    assert call(M, "complete_task", id=tid, status="bogus")[1] is True
    return tid


def register(name, token=R):
    return raw({"name": name}, token, "register")


PING = {"jsonrpc": "2.0", "id": 1, "method": "ping"}


def check_registration(tid):
    for token in (None, "wrong", C, M):
        assert register("codex", token)[0] == 401
    assert raw(PING, R)[0] == 401
    for name in ("", "research!", "a" * 65, "A", 1, None):
        assert register(name)[0] == 400
    for name in ("writer", "research"):
        assert register(name)[0] == 409
    with ThreadPoolExecutor(2) as pool:
        results = sorted(pool.map(register, ["codex", "codex"]))
    assert [s for s, _ in results] == [201, 409]
    token = results[0][1]["token"]
    assert results[0][1]["name"] == "codex"
    assert register("other", token)[0] == 401
    assert register("codex")[0] == 409
    assert raw(PING, token)[0] == 200
    assert raw(dict(PING, params=["bad"]), token)[1]["error"]["code"] == -32602
    assert call(token, "get_task", id={"bad": True}) == ({"error": "id must be a string"}, True)
    for field in ("me", "sender"):
        assert call(token, "post_task", to="research", kind="ping", **{field: "writer"})[1]
    assert call(token, "get_task", id=tid)[1]
    assert call(token, "complete_task", id=tid)[1]
    assert call(token, "list_tasks")[0]["tasks"] == []
    assert call(token, "claim_task")[0]["task"] is None
    temporary = register("temporary")[1]["token"]
    assert raw({"name": "research"}, M, "unregister")[0] == 403
    assert raw({"name": "codex"}, temporary, "unregister")[0] == 403
    assert raw({"name": "temporary"}, temporary, "unregister")[0] == 204
    assert raw(PING, temporary)[0] == 401
    assert raw(PING, token)[0] == 200
    assert register("temporary")[0] == 409
    assert call(M, "post_task", to="temporary", kind="ping")[1]
    sent = call(token, "post_task", to="research", kind="ping", key="k1")[0]
    assert not sent["duplicate"] and sent["task"]["id"] != tid and sent["task"]["key"] == "k1"
    task = call(M, "claim_task")[0]["task"]
    assert task["sender"] == "codex" and task["id"] == sent["task"]["id"]
    assert call(C, "get_task", id=task["id"])[1]
    call(M, "complete_task", id=task["id"], result="pong")
    assert call(token, "get_task", id=task["id"])[0]["task"]["result"] == "pong"
    call(M, "post_task", to=task["sender"], kind="reply")
    reply = call(token, "claim_task")[0]["task"]
    assert reply["sender"] == "research" and reply["kind"] == "reply"
    assert not call(token, "complete_task", id=reply["id"])[1]
    return token


def check_limits():
    assert raw([PING] * 21, M)[0] == 400
    assert raw([PING] * 20, M)[0] == 200
    assert raw("x" * (256 * 1024 + 1), M)[0] == 413
    fill = dict(PING, method="tools/call", params={"name": "post_task", "arguments": {"to": "research", "kind": "ping"}})
    # One future task already occupies a slot. No sender can fill the whole queue.
    for index, n in enumerate((19, 20, 20, 20, 20)):
        sender = C if not index else register(f"sender{index}")[1]["token"]
        status, batch = raw([dict(fill, id=i) for i in range(n)], sender)
        assert status == 200 and all(not r["result"]["isError"] for r in batch)
        assert call(sender, "post_task", to="research", kind="ping")[1]
    outsider = register("last")[1]["token"]
    assert call(outsider, "post_task", to="research", kind="ping")[1]
    assert call(C, "post_task", to="research", kind="ping", key="k1")[0]["duplicate"]


def check_restart(root, token):
    if not WORKER:
        with sqlite3.connect(root / "test.db") as db:
            digest, = db.execute("SELECT token_hash FROM registered_agents WHERE name='codex'").fetchone()
            assert digest == hashlib.sha256(token.encode()).hexdigest()
    with server(root, REGISTRATION_TOKEN="", CLAIMERS="research"):
        assert register("other")[0] == 404
        assert raw(PING, token)[0] == 200
        tools = raw(dict(PING, method="tools/list"), token)[1]["result"]["tools"]
        assert {t["name"] for t in tools} == {"post_task", "get_task", "list_tasks", "find_agents"}
        assert call(token, "claim_task")[1]
        assert call(token, "complete_task", id="unknown")[1]
        assert call(M, "post_task", to="codex", kind="reply")[1]
        assert call(token, "post_task", to="research", kind="ping", key="k1")[0]["duplicate"]
        assert call(M, "claim_task")[0]["task"]
    override = secrets.token_hex(32)
    with server(root, TOKENS=f"research:{M},Codex:{override}", RATE_LIMIT_PER_MINUTE="2"):
        assert register("writer")[0] == 409  # prior task history
        assert raw(PING, token)[0] == 401
        assert raw(PING, override)[0] == 200
        if not WORKER:
            codes = [raw(PING, M)[0] for _ in range(6)]
            assert codes[:2] == [200, 200] and 429 in codes


def check_upgrade(root):
    # Start from the original global UNIQUE constraint with a completed task.
    fixture = """
        CREATE TABLE tasks (
          id TEXT PRIMARY KEY, key TEXT UNIQUE, sender TEXT, recipient TEXT, kind TEXT,
          payload TEXT, status TEXT, result TEXT, attempts INTEGER, lease_until REAL,
          not_before REAL, created_at REAL, updated_at REAL
        );
        INSERT INTO tasks VALUES
          ('old','shared','writer','research','ping','{}','done','"pong"',1,NULL,NULL,1,2);
    """
    if WORKER:
        worker_project(root)
        subprocess.run([HERE / "node_modules/.bin/cf", "d1", "raw", "DB", "--local",
                        "--sql", fixture], check=True, cwd=root, stdout=subprocess.DEVNULL,
                       env={k: v for k, v in os.environ.items() if k != "BRIDGE_D1_ID"})
    else:
        with sqlite3.connect(root / "test.db") as db:
            db.executescript(fixture)
    with server(root):
        old = call(C, "post_task", to="research", kind="ping", key="shared")[0]
        assert old["duplicate"] and old["task"]["id"] == "old" and old["task"]["result"] == "pong"
        other = register("other")[1]["token"]
        assert call(other, "get_task", id="old")[1]
        assert not call(other, "post_task", to="research", kind="ping", key="shared")[0]["duplicate"]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        with server(root):
            token = check_registration(check_tasks())
            check_limits()
        if not URL:
            check_restart(root, token)
            with tempfile.TemporaryDirectory() as legacy:
                check_upgrade(Path(legacy))
    print("ok")
