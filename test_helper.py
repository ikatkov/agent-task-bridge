"""End-to-end workspace helper tests (bridge.py). Requires git and OpenSSL. Isolated local TLS server."""
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

HELPER = Path(__file__).resolve().parent / "skills/agent-task-bridge/scripts/bridge.py"
SECRET = secrets.token_hex(32)


class MockBridgeState:
    def __init__(self):
        self.lock = threading.Lock()
        self.agents = {}  # token -> {"name": ..., "description": ...}
        self.names = set()
        self.tasks = {}
        self.requests = []


STATE = MockBridgeState()


class MockHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"null")
        STATE.requests.append(self.path)
        auth = self.headers.get("Authorization") or ""
        token = auth[7:] if auth.startswith("Bearer ") else ""

        if self.path == "/redirect/register":
            return self._send(307, {"code": "redirect"}, {"Location": "/register"})
        if self.path == "/unknown/register":
            return self._send(503, {"code": "internal_error"})

        if self.path == "/register":
            if token != SECRET:
                return self._send(401, {"code": "unauthorized"})
            name = body["name"]
            desc = body.get("description", "")
            with STATE.lock:
                if name in STATE.names:
                    return self._send(409, {"code": "name_unavailable"})
                STATE.names.add(name)
                issued = "agent_" + secrets.token_hex(32)
                STATE.agents[issued] = {"name": name, "description": desc}
            return self._send(201, {"id": secrets.token_hex(16), "name": name, "description": desc, "scope": "exchange", "token": issued})

        with STATE.lock:
            agent = STATE.agents.get(token)
        if not agent:
            return self._send(401, {"code": "unauthorized"})

        if self.path == "/unregister":
            if body != {"name": agent["name"]}:
                return self._send(403, {"code": "self_revocation_only"})
            with STATE.lock:
                STATE.agents.pop(token, None)
            return self._send(200, {"revoked": True, "name": agent["name"], "state": "revoked"})

        if self.path == "/mcp":
            method = body.get("method")
            mid = body.get("id")
            if method == "ping":
                return self._send(200, {"jsonrpc": "2.0", "id": mid, "result": {}})
            if method == "tools/call":
                tname = body["params"]["name"]
                args = body["params"].get("arguments", {})
                with STATE.lock:
                    if tname == "post_task":
                        tid = secrets.token_hex(6)
                        task = {
                            "id": tid,
                            "sender": agent["name"],
                            "recipient": args["to"],
                            "kind": args["kind"],
                            "status": "pending",
                            "attempts": 0,
                            "result": None,
                        }
                        STATE.tasks[tid] = task
                        out, err = {"duplicate": False, "task": task}, False
                    elif tname == "claim_task":
                        found = next((t for t in STATE.tasks.values() if t["recipient"] == agent["name"] and t["status"] == "pending"), None)
                        if found:
                            found["status"] = "claimed"
                            found["attempts"] += 1
                        out, err = {"task": found}, False
                    elif tname == "complete_task":
                        t = STATE.tasks.get(args["id"])
                        if not t or t["recipient"] != agent["name"]:
                            out, err = {"code": "task_not_found"}, True
                        elif t["status"] != "claimed" or t["attempts"] != args.get("attempt"):
                            out, err = {"code": "stale_or_expired_lease"}, True
                        else:
                            t["status"] = args.get("status", "done")
                            t["result"] = args.get("result")
                            out, err = {"already_finished": False, "task": t}, False
                    elif tname == "get_task":
                        t = STATE.tasks.get(args["id"])
                        out, err = ({"task": t}, False) if t else ({"code": "task_not_found"}, True)
                    elif tname == "list_tasks":
                        mine = [t for t in STATE.tasks.values() if agent["name"] in (t["sender"], t["recipient"])]
                        out, err = {"tasks": mine}, False
                    else:
                        out, err = {"code": "unknown_tool"}, True
                return self._send(200, {
                    "jsonrpc": "2.0",
                    "id": mid,
                    "result": {"content": [{"type": "text", "text": json.dumps(out)}], "isError": err},
                })
        return self._send(404)


class WorkspaceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        p = Path(tmp.name)
        cls.cert = p / "cert.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", p / "key.pem", "-out", cls.cert],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, p / "key.pem")
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
        srv.socket = context.wrap_socket(srv.socket, server_side=True)
        cls.addClassCleanup(srv.server_close)
        cls.addClassCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        cls.url = f"https://127.0.0.1:{srv.server_port}/mcp"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.cwd = self.root / "work"
        # Group-writable workspace root must now be accepted (relaxed per v2 review).
        self.cwd.mkdir(mode=0o775)
        self.git("init", "-q")
        self.folder = self.cwd / ".context/agent-task-bridge"
        self.env = dict(
            PATH=os.environ["PATH"],
            SSL_CERT_FILE=str(self.cert),
            BRIDGE_MCP_URL=self.url,
            PASEO_AGENT_ID=secrets.token_hex(16),
        )
        STATE.requests.clear()

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.cwd)

    def cli(self, *args, stdin="", error=False, **settings):
        run = subprocess.run(
            [sys.executable, "-I", HELPER, *args],
            input=stdin,
            text=True,
            cwd=self.cwd,
            env={**self.env, **settings},
            capture_output=True,
            timeout=20,
            umask=0,
        )
        self.assertNotIn(SECRET, run.stdout + run.stderr)
        self.assertNotRegex(run.stdout + run.stderr, r"agent_[a-f0-9]{64}|Traceback")
        self.assertEqual(run.returncode != 0, error, run.stderr)
        return run.stderr if error else json.loads(run.stdout)

    def register(self, **settings):
        return self.cli("register", "design-review", "--description", "Local session helper", stdin=SECRET, **settings)

    def test_concurrent_resume_and_revoke(self):
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda _: self.register(), range(2)))
        self.assertEqual({r["state"] for r in results}, {"registered", "existing"})
        self.assertEqual(STATE.requests, ["/register"])
        self.assertEqual(self.cli("register", "different")["name"], results[0]["name"])
        self.assertEqual(STATE.requests, ["/register"])
        path, = self.folder.glob("*.json")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.folder.stat().st_mode), 0o700)
        # 0644 on .gitignore must be allowed (still owned, non-group-writable).
        (self.folder / ".gitignore").chmod(0o644)
        self.assertEqual(self.cli("status")["state"], "existing")
        self.assertEqual(self.git("status", "--porcelain"), b"")
        self.assertEqual(self.cli("revoke")["state"], "revoked")
        self.assertFalse(path.exists())
        self.assertNotEqual(self.register()["name"], results[0]["name"])

    def test_independent_sessions_and_attempt_fencing(self):
        first = self.register()
        other = dict(PASEO_AGENT_ID="", CODEX_THREAD_ID=self.env["PASEO_AGENT_ID"])
        second = self.register(**other)
        self.assertNotEqual(first["name"], second["name"])
        msg = json.dumps(dict(to=second["name"], kind="ping", key="one"))
        task = self.cli("call", "post_task", stdin=msg)["task"]
        claimed = self.cli("call", "claim_task", **other)["task"]
        self.assertEqual(claimed["id"], task["id"])
        # Missing attempt must fail locally.
        err = self.cli("call", "complete_task", stdin=json.dumps(dict(id=task["id"], result="pong")), error=True, **other)
        self.assertIn("attempt", err)
        # Correct attempt succeeds.
        self.cli("call", "complete_task", stdin=json.dumps(dict(id=task["id"], attempt=claimed["attempts"], result="pong")), **other)
        result = self.cli("call", "get_task", stdin=json.dumps(dict(id=task["id"])))
        self.assertEqual(result["task"]["result"], "pong")

    def test_identity_and_description_checks(self):
        self.register(error=True, PASEO_AGENT_ID="")
        self.register(error=True, BRIDGE_SESSION_ID="generic")
        self.cli("register", "../bad", stdin=SECRET, error=True)
        self.cli("register", "good", "--description", "zero\u200bwidth", stdin=SECRET, error=True)
        self.cli("register", "good", "--description", "leaked " + "a" * 64, stdin=SECRET, error=True)
        self.assertFalse(STATE.requests)

    def test_git_and_permissions(self):
        self.folder.mkdir(parents=True, mode=0o700)
        (self.folder / "tracked").touch()
        self.git("add", "-f", ".context/agent-task-bridge/tracked")
        self.register(error=True)
        self.assertFalse(STATE.requests)
        self.git("rm", "--cached", "-q", ".context/agent-task-bridge/tracked")
        self.folder.chmod(0o755)
        self.register(error=True)
        self.folder.chmod(0o700)
        (self.folder / ".gitignore").write_text("!*.json\n")
        self.register(error=True)
        self.assertFalse(STATE.requests)

    def test_symlinks_and_modes(self):
        (self.cwd / ".context").symlink_to(self.root)
        self.register(error=True)
        (self.cwd / ".context").unlink()
        (self.cwd / ".context").mkdir(mode=0o700)
        self.folder.symlink_to(self.root)
        self.register(error=True)
        self.folder.unlink()
        self.assertFalse(STATE.requests)
        self.register()
        path, = self.folder.glob("*.json")
        path.chmod(0o644)
        self.cli("status", error=True)
        path.chmod(0o600)
        saved = self.root / "copy"
        path.rename(saved)
        path.symlink_to(saved)
        self.register(error=True)
        path.unlink()
        os.link(saved, path)
        self.register(error=True)
        self.assertEqual(STATE.requests, ["/register"])

    def test_secret_file_and_stale_token(self):
        secret = self.root / "enrollment"
        secret.write_text(SECRET)
        secret.chmod(0o644)
        self.cli("register", "test", BRIDGE_REGISTRATION_FILE=str(secret), error=True)
        secret.chmod(0o600)
        self.cli("register", "test", BRIDGE_REGISTRATION_FILE=str(secret))
        path, = self.folder.glob("*.json")
        token = json.loads(path.read_text())["token"]
        with STATE.lock:
            STATE.agents.pop(token, None)
        self.assertEqual(self.cli("revoke")["state"], "stale")
        self.assertFalse(path.exists())

    def test_origin_and_tls(self):
        self.register(error=True, BRIDGE_MCP_URL=self.url.replace("https:", "http:"))
        self.register(error=True, SSL_CERT_FILE="/dev/null")
        self.assertFalse(STATE.requests)
        other = self.url.replace("/mcp", "/redirect/mcp")
        self.register(error=True, BRIDGE_MCP_URL=other)
        self.assertEqual(STATE.requests, ["/redirect/register"])
        self.assertFalse(list(self.folder.glob("*.json")))

    def test_resume_and_uncertain_enrollment(self):
        expected = self.register()
        path, = self.folder.glob("*.json")
        path.rename(path.with_suffix(".pending"))
        self.assertEqual(self.cli("status"), dict(name=expected["name"], state="recovered"))
        self.cli("call", "list_tasks", error=True, BRIDGE_MCP_URL=self.url.replace("/mcp", "/other/mcp"))

    def test_uncertain_enrollment(self):
        settings = dict(error=True, BRIDGE_MCP_URL=self.url.replace("/mcp", "/unknown/mcp"))
        self.register(**settings)
        attempt, = self.folder.glob("*.attempt")
        self.assertNotIn(SECRET, attempt.read_text())
        self.assertIn(json.loads(attempt.read_text())["name"], self.register(**settings))
        self.assertEqual(STATE.requests, ["/unknown/register"])


if __name__ == "__main__":
    unittest.main()
