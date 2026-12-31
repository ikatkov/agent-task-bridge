"""End-to-end skill tests. Requires git and OpenSSL. Uses an isolated local TLS server."""
import hashlib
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
from unittest.mock import patch

HELPER = Path(__file__).resolve().parent / "skills/agent-task-bridge/scripts/bridge.py"
SECRET = secrets.token_hex(32)
RESEARCH = secrets.token_hex(32)
with patch.dict(os.environ, TOKENS=f"research:{RESEARCH}", REGISTRATION_TOKEN=SECRET, DB=":memory:",
                RATE_LIMIT_PER_MINUTE="1000", CLAIMERS=""):
    import server


class Handler(server.Handler):
    requests = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.requests.append(self.path)
        if self.path == "/redirect/register":
            return self._send(307, {"error": SECRET}, {"Location": "/register"})
        if self.path == "/unknown/register":
            return self._send(503, {"error": SECRET})
        super().do_POST()


class WorkspaceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        p = Path(tmp.name)
        cls.cert = p / "cert.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", p / "key.pem", "-out", cls.cert], check=True, stderr=subprocess.DEVNULL)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, p / "key.pem")
        http = server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        http.socket = context.wrap_socket(http.socket, server_side=True)
        cls.addClassCleanup(http.server_close)
        cls.addClassCleanup(http.shutdown)
        threading.Thread(target=http.serve_forever, daemon=True).start()
        cls.url = f"https://127.0.0.1:{http.server_port}/mcp"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.cwd = self.root / "work"
        self.cwd.mkdir(mode=0o700)
        self.git("init", "-q")
        self.folder = self.cwd / ".context/agent-task-bridge"
        self.env = dict(PATH=os.environ["PATH"], SSL_CERT_FILE=str(self.cert),
                        BRIDGE_MCP_URL=self.url, PASEO_AGENT_ID=secrets.token_hex(16))
        Handler.requests.clear()

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.cwd)

    def cli(self, *args, stdin="", error=False, **settings):
        run = subprocess.run([sys.executable, "-I", HELPER, *args], input=stdin, text=True, cwd=self.cwd,
                             env={**self.env, **settings}, capture_output=True, timeout=20, umask=0)
        self.assertNotIn(SECRET, run.stdout + run.stderr)
        self.assertNotRegex(run.stdout + run.stderr, r"agent_[a-f0-9]{64}|Traceback")
        self.assertEqual(run.returncode != 0, error, run.stderr)
        return run.stderr if error else json.loads(run.stdout)

    def register(self, **settings):
        return self.cli("register", "design-review", stdin=SECRET, **settings)

    def test_concurrent_resume_and_revoke(self):
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda _: self.register(), range(2)))
        self.assertEqual({r["state"] for r in results}, {"registered", "existing"})
        self.assertEqual(Handler.requests, ["/register"])
        self.assertEqual(self.cli("register", "different")["name"], results[0]["name"])
        self.assertEqual(Handler.requests, ["/register"])
        path, = self.folder.glob("*.json")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.folder.stat().st_mode), 0o700)
        self.assertNotIn(SECRET, path.read_text())
        self.assertNotIn(self.env["PASEO_AGENT_ID"], path.read_text())
        self.assertEqual(self.git("status", "--porcelain"), b"")
        self.assertEqual(self.cli("revoke")["state"], "revoked")
        self.assertFalse(path.exists())
        self.assertNotEqual(self.register()["name"], results[0]["name"])

    def test_independent_sessions(self):
        first = self.register()
        other = dict(PASEO_AGENT_ID="", CODEX_THREAD_ID=self.env["PASEO_AGENT_ID"])
        second = self.register(**other)
        self.assertNotEqual(first["name"], second["name"])
        self.assertEqual(len(list(self.folder.glob("*.json"))), 2)
        msg = json.dumps(dict(to=second["name"], kind="ping", key="one"))
        task = self.cli("call", "post_task", stdin=msg)["task"]
        self.assertEqual(task["sender"], first["name"])
        self.assertEqual(self.cli("call", "claim_task", **other)["task"]["id"], task["id"])
        self.cli("call", "complete_task", stdin=json.dumps(dict(id=task["id"], result="pong")), **other)
        result = self.cli("call", "get_task", stdin=json.dumps(dict(id=task["id"])))
        self.assertEqual(result["task"]["result"], "pong")

    def test_identity_checks(self):
        self.register(error=True, PASEO_AGENT_ID="")
        self.register(error=True, BRIDGE_SESSION_ID="generic")
        self.cli("register", "../bad", stdin=SECRET, error=True)
        self.cli("register", "a" * 52, stdin=SECRET, error=True)
        self.assertFalse(Handler.requests)
        self.register(BRIDGE_SESSION_ID="custom:12345")
        self.register(BRIDGE_SESSION_ID="other:12345")
        one, two = self.folder.glob("*.json")
        one.write_bytes(two.read_bytes())
        self.assertNotEqual(one.stem, json.loads(one.read_text())["session"])
        for sid in ("custom:12345", "other:12345"):
            if hashlib.sha256(f"BRIDGE_SESSION_ID={sid}".encode()).hexdigest() == one.stem:
                self.cli("call", "list_tasks", BRIDGE_SESSION_ID=sid, error=True)
        self.assertEqual(Handler.requests, ["/register", "/register"])

    def test_git_and_permissions(self):
        self.folder.mkdir(parents=True, mode=0o700)
        (self.folder / "tracked").touch()
        self.git("add", "-f", ".context/agent-task-bridge/tracked")
        self.register(error=True)
        self.assertFalse(Handler.requests)
        self.git("rm", "--cached", "-q", ".context/agent-task-bridge/tracked")
        self.folder.chmod(0o755)
        self.register(error=True)
        self.folder.chmod(0o700)
        (self.folder / ".gitignore").write_text("!*.json\n")
        self.register(error=True)
        self.assertFalse(Handler.requests)

    def test_symlinks_and_modes(self):
        (self.cwd / ".context").symlink_to(self.root)
        self.register(error=True)
        (self.cwd / ".context").unlink()
        (self.cwd / ".context").mkdir()
        self.folder.symlink_to(self.root)
        self.register(error=True)
        self.folder.unlink()
        self.assertFalse(Handler.requests)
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
        self.assertEqual(Handler.requests, ["/register"])

    def test_secret_file_and_stale_token(self):
        secret = self.root / "enrollment"
        secret.write_text(SECRET)
        secret.chmod(0o644)
        self.cli("register", "test", BRIDGE_REGISTRATION_FILE=str(secret), error=True)
        secret.chmod(0o600)
        self.cli("register", "test", BRIDGE_REGISTRATION_FILE=str(secret))
        path, = self.folder.glob("*.json")
        token = json.loads(path.read_text())["token"]
        with server.lock:
            server.db.execute("UPDATE registered_agents SET token_hash=NULL WHERE token_hash=?",
                              (server.token_hash(token),))
        self.assertEqual(self.cli("revoke")["state"], "stale")
        self.assertFalse(path.exists())

    def test_origin_and_tls(self):
        self.register(error=True, BRIDGE_MCP_URL=self.url.replace("https:", "http:"))
        self.register(error=True, SSL_CERT_FILE="/dev/null")
        self.assertFalse(Handler.requests)
        other = self.url.replace("/mcp", "/redirect/mcp")
        self.register(error=True, BRIDGE_MCP_URL=other)
        self.assertEqual(Handler.requests, ["/redirect/register"])
        self.register(error=True, BRIDGE_MCP_URL=other)
        self.assertEqual(Handler.requests, ["/redirect/register"])
        self.assertFalse(list(self.folder.glob("*.json")))

    def test_resume_after_interruption(self):
        expected = self.register()
        path, = self.folder.glob("*.json")
        path.rename(path.with_suffix(".pending"))
        self.assertEqual(self.cli("status"), dict(name=expected["name"], state="recovered"))
        self.cli("call", "list_tasks", error=True, BRIDGE_MCP_URL=self.url.replace("/mcp", "/other/mcp"))
        self.assertEqual(Handler.requests, ["/register"])

    def test_uncertain_enrollment(self):
        settings = dict(error=True, BRIDGE_MCP_URL=self.url.replace("/mcp", "/unknown/mcp"))
        self.register(**settings)
        attempt, = self.folder.glob("*.attempt")
        self.assertNotIn(SECRET, attempt.read_text())
        self.assertIn(json.loads(attempt.read_text())["name"], self.register(**settings))
        self.assertEqual(Handler.requests, ["/unknown/register"])


if __name__ == "__main__":
    unittest.main()
