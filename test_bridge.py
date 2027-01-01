"""End-to-end black-box tests for AgentBus v3 (API Worker + Admin Worker + local D1)."""
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

HERE = Path(__file__).resolve().parent
CF_BIN = str(HERE / "node_modules/.bin/cf")
OWNER_EMAIL = "owner@example.com"
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def stage_project(root):
    for rel in ("cloudflare.config.ts", "package.json", "PAIRING.txt"):
        shutil.copyfile(HERE / rel, root / rel)
    shutil.copytree(HERE / "src", root / "src")
    shutil.copytree(HERE / "admin", root / "admin")
    shutil.copytree(HERE / "migrations", root / "migrations")
    (root / "node_modules").symlink_to(HERE / "node_modules", target_is_directory=True)


def http_req(url, method="GET", body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            raw = r.read()
            ctype = r.headers.get("Content-Type", "")
            parsed = json.loads(raw) if "application/json" in ctype and raw else raw.decode("utf-8", "replace")
            return r.status, dict(r.headers), parsed
    except urllib.error.HTTPError as e:
        raw = e.read()
        ctype = e.headers.get("Content-Type", "")
        try:
            parsed = json.loads(raw) if "application/json" in ctype and raw else raw.decode("utf-8", "replace")
        except ValueError:
            parsed = raw.decode("utf-8", "replace")
        return e.code, dict(e.headers), parsed


class BridgeHarness:
    def __init__(self, api_base, admin_base):
        self.api_base = api_base
        self.admin_base = admin_base

    def admin_get(self, path, headers=None):
        return http_req(self.admin_base + path, "GET", headers=headers)

    def admin_post(self, path, body, headers=None):
        hdrs = {
            "Origin": self.admin_base,
            "Content-Type": "application/json",
            "Sec-Fetch-Site": "same-origin",
        }
        if headers is not None:
            hdrs.update(headers)
        return http_req(self.admin_base + path, "POST", body=body, headers=hdrs)

    def api_post(self, path, body, token=None, extra_headers=None):
        hdrs = {"Content-Type": "application/json"}
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        if extra_headers:
            hdrs.update(extra_headers)
        return http_req(self.api_base + path, "POST", body=body, headers=hdrs)

    def mcp_call(self, token, tool, **args):
        status, _, data = self.api_post(
            "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}},
            token=token,
        )
        assert status == 200, (tool, status, data)
        res = data["result"]
        return json.loads(res["content"][0]["text"]), res["isError"]

    def invite(self, scope, target_agent_id=None, alias=None, trust_level=None, trust_window_seconds=None):
        body = {"scope": scope, "target_agent_id": target_agent_id}
        if alias is not None:
            body["alias"] = alias
        if trust_level is not None:
            body["trust_level"] = trust_level
        if trust_window_seconds is not None:
            body["trust_window_seconds"] = trust_window_seconds
        status, _, data = self.admin_post("/api/invite", body)
        assert status == 201, ("invite", status, data)
        inv_id, secret = data["link"].split("/p/")[1].split("#")
        return {
            "id": inv_id,
            "secret": secret,
            "link": data["link"],
            "alias": data.get("alias"),
            "expires_at": data["expires_at"],
        }

    def mint(self, name, description, scope="exchange", target_agent_id=None, ttl_days=None, alias="_AUTO", trust_level=None):
        if alias == "_AUTO":
            alias_val = name.lower() if re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name.lower()) else None
        else:
            alias_val = alias
        body = {
            "name": name,
            "description": description,
            "scope": scope,
            "target_agent_id": target_agent_id,
            "ttl_days": ttl_days,
        }
        if alias_val is not None:
            body["alias"] = alias_val
        if trust_level is not None:
            body["trust_level"] = trust_level
        status, _, data = self.admin_post("/api/mint", body)
        assert status == 201, ("mint", status, data)
        assert UUID_RE.fullmatch(data["id"]), data
        return data

    def claim_and_activate(self, inv, name, description, email=None):
        body = {"id": inv["id"], "description": description}
        if name is not None:
            body["name"] = name
        if email is not None:
            body["email"] = email
        status, _, claimed = self.api_post("/pair/claim", body, token=inv["secret"])
        assert status == 201 and claimed["state"] == "pending", (status, claimed)
        assert UUID_RE.fullmatch(claimed["id"]), claimed
        token = claimed["token"]
        assert re.fullmatch(r"pair_[0-9a-f]{64}", token)
        # Pending token must not reach /mcp, /api/*, or /unregister.
        assert self.api_post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token=token)[0] == 401
        assert self.api_post("/api/list_tasks", {}, token=token)[0] == 401
        assert self.api_post("/unregister", {"name": claimed["name"]}, token=token)[0] == 401
        status, _, active = self.api_post("/pair/status", {}, token=token)
        assert status == 200 and active["state"] == "active", (status, active)
        return claimed["id"], token, active


TEST_WEBHOOK_KEY = b"agentbus-test-webhook-secret-32b"
TEST_WEBHOOK_SECRET = "whsec_" + base64.b64encode(TEST_WEBHOOK_KEY).decode()


def sign_svix(raw_body, svix_id="msg_test1", ts=None, secret_bytes=TEST_WEBHOOK_KEY):
    ts_str = str(int(time.time()) if ts is None else ts)
    signed = f"{svix_id}.{ts_str}.{raw_body}".encode("utf-8")
    sig = base64.b64encode(hmac.new(secret_bytes, signed, hashlib.sha256).digest()).decode()
    return {
        "Content-Type": "application/json",
        "svix-id": svix_id,
        "svix-timestamp": ts_str,
        "svix-signature": f"v1,{sig}",
    }


def raw_http_post(url, raw_body, headers):
    req = urllib.request.Request(url, data=raw_body.encode("utf-8"), method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw) if raw else None
        except ValueError:
            return e.code, raw.decode("utf-8", "replace")


@contextmanager
def start_stack(root, *, lease_seconds="1", access_email=OWNER_EMAIL, ui_owner=OWNER_EMAIL):
    stage_project(root)
    persist = root / ".state"
    (root / ".dev.vars").write_text(
        f"UI_OWNER={ui_owner}\nLEASE_SECONDS={lease_seconds}\nMAX_ATTEMPTS=2\nRESEND_WEBHOOK_SECRET={TEST_WEBHOOK_SECRET}\n"
    )
    base_env = {k: v for k, v in os.environ.items() if k not in ("BRIDGE_D1_ID", "BRIDGE_LOCAL_ACCESS_EMAIL")}
    base_env["BRIDGE_D1_ID"] = "00000000-0000-4000-8000-000000000001"
    base_env["WRANGLER_SEND_METRICS"] = "false"

    for mig in sorted((HERE / "migrations").glob("*.sql")):
        schema_sql = "\n".join(line for line in mig.read_text().splitlines() if not line.startswith("--"))
        subprocess.run(
            [CF_BIN, "d1", "raw", base_env["BRIDGE_D1_ID"], "--local", f"--sql={schema_sql}"],
            cwd=root,
            env=base_env,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

    api_port = free_port()
    admin_port = free_port()
    api_insp = free_port()
    admin_insp = free_port()
    api_base = f"http://127.0.0.1:{api_port}"
    admin_base = f"http://127.0.0.1:{admin_port}"

    admin_env = dict(base_env)
    if access_email:
        admin_env["BRIDGE_LOCAL_ACCESS_EMAIL"] = access_email

    api_cmd = [
        CF_BIN, "dev", "--", "--local",
        "--port", str(api_port), "--inspector-port", str(api_insp), "--ip", "127.0.0.1",
    ]
    admin_cmd = [
        CF_BIN, "dev", "--mode", "admin", "--", "--local",
        "--port", str(admin_port), "--inspector-port", str(admin_insp), "--ip", "127.0.0.1",
    ]

    with tempfile.TemporaryFile("w+") as api_log, tempfile.TemporaryFile("w+") as admin_log:
        api_proc = subprocess.Popen(api_cmd, cwd=root, env=base_env, stdout=api_log, stderr=subprocess.STDOUT)
        admin_proc = None
        try:
            for _ in range(180):
                assert api_proc.poll() is None, "api worker exited during startup"
                try:
                    code, _, _ = http_req(api_base + "/mcp", "GET")
                    if code in (200, 401, 403, 405):
                        break
                except (urllib.error.URLError, OSError, http.client.HTTPException):
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError("api worker not ready")

            admin_proc = subprocess.Popen(admin_cmd, cwd=root, env=admin_env, stdout=admin_log, stderr=subprocess.STDOUT)
            for _ in range(180):
                assert admin_proc.poll() is None, "admin worker exited during startup"
                try:
                    code, _, _ = http_req(admin_base + "/api/state", "GET")
                    if code in (200, 401, 403, 405):
                        break
                except (urllib.error.URLError, OSError, http.client.HTTPException):
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError("admin worker not ready")
            yield BridgeHarness(api_base, admin_base), persist
        except Exception:
            api_log.seek(0)
            admin_log.seek(0)
            print("=== API LOG ===\n" + api_log.read()[-1500:], file=sys.stderr)
            print("=== ADMIN LOG ===\n" + admin_log.read()[-1500:], file=sys.stderr)
            raise
        finally:
            api_proc.terminate()
            if admin_proc is not None:
                admin_proc.terminate()
            api_proc.wait(timeout=10)
            if admin_proc is not None:
                admin_proc.wait(timeout=10)


def test_access_denial_and_csrf():
    with tempfile.TemporaryDirectory() as td:
        # Wrong email even with forged Cf-Access header must fail closed with 403.
        with start_stack(Path(td), access_email="attacker@evil.example", ui_owner=OWNER_EMAIL) as (h, _):
            code, hdrs, _ = h.admin_get(
                "/api/state", headers={"Cf-Access-Authenticated-User-Email": OWNER_EMAIL}
            )
            assert code == 403, (code, hdrs)
            assert "no-store" in hdrs.get("Cache-Control", "")
            assert hdrs.get("X-Content-Type-Options") == "nosniff"

    with tempfile.TemporaryDirectory() as td:
        # Missing Access identity must fail closed with 403.
        with start_stack(Path(td), access_email="", ui_owner=OWNER_EMAIL) as (h, _):
            code, _, _ = h.admin_get("/", headers={"Cf-Access-Authenticated-User-Email": OWNER_EMAIL})
            assert code == 403, code

    with tempfile.TemporaryDirectory() as td:
        # Valid owner: check security headers, CSRF, method restrictions, and no /admin or /register on API Worker.
        with start_stack(Path(td)) as (h, _):
            code, hdrs, html = h.admin_get("/")
            assert code == 200 and "AgentBus" in html
            assert "default-src 'self'" in hdrs.get("Content-Security-Policy", "")
            assert hdrs.get("Cross-Origin-Resource-Policy") == "same-origin"
            assert hdrs.get("Cross-Origin-Opener-Policy") == "same-origin"

            # Cross-origin POST, bad Content-Type, bad Sec-Fetch-Site, and PUT/DELETE must fail.
            assert h.admin_post("/api/invite", {"scope": "exchange"}, {"Origin": "https://evil.example"})[0] == 403
            assert h.admin_post("/api/invite", {"scope": "exchange"}, {"Content-Type": "text/plain"})[0] == 403
            assert h.admin_post("/api/invite", {"scope": "exchange"}, {"Sec-Fetch-Site": "cross-site"})[0] == 403
            assert http_req(h.admin_base + "/api/invite", "DELETE")[0] == 405

            # Public API Worker must have NO /admin/*, /pair/admin/*, or legacy /register routes.
            assert h.api_post("/admin/invite", {"scope": "exchange"})[0] == 404
            assert h.api_post("/pair/admin/invite", {"scope": "exchange"})[0] == 404
            assert h.api_post("/register", {"name": "legacy"}, token="x" * 64)[0] == 404


def test_core_lifecycle_and_uuid_identity():
    with tempfile.TemporaryDirectory() as td:
        with start_stack(Path(td), lease_seconds="1") as (h, _):
            # 1. Mint Muse with explicit alias="muse" and friendly display name="Muse".
            muse = h.mint("Muse", "Personal assistant with web research", scope="exchange", ttl_days=30, alias="muse")
            muse_id, muse_token = muse["id"], muse["token"]
            assert muse["alias"] == "muse" and muse["name"] == "Muse"
            assert re.fullmatch(r"pair_[0-9a-f]{64}", muse_token)
            assert muse["expires_at"] is not None

            # Mint a second exchange peer (operator-minted, like a local connector).
            codex = h.mint("Codex Work", "Coding assistant", scope="exchange", alias="codex-work")
            codex_id, codex_token = codex["id"], codex["token"]

            # 2. Blank invite claimed with duplicate display name "muse" succeeds with alias=None (zero 409!).
            dup_inv = h.invite("exchange")
            dup_id, dup_token, dup_active = h.claim_and_activate(dup_inv, "muse", "Second agent calling itself muse")
            assert dup_id != muse_id
            assert dup_active["alias"] is None and dup_active["name"] == "muse", dup_active

            # Unverified display name ("Muse" or "Second") cannot hijack routing; UUID works!
            # Sending to "muse" reaches the REAL alias holder (`muse_id`), NOT `dup_id`!
            p_alias, err = h.mcp_call(codex_token, "post_task", to="muse", kind="check_alias", payload={"text": "for real muse"})
            assert not err and p_alias["task"]["recipient_id"] == muse_id, p_alias
            assert h.mcp_call(dup_token, "claim_task")[0]["task"] is None
            claimed_muse = h.mcp_call(muse_token, "claim_task")[0]["task"]
            assert claimed_muse["id"] == p_alias["task"]["id"]
            assert h.mcp_call(muse_token, "complete_task", id=claimed_muse["id"], attempt=1, result={"reply": "real muse"})[1] is False

            # Addressing the unaliased agent by its UUID works cleanly, AND its label includes its short UUID
            # so an alias-less agent named "muse" can NEVER spoof verified alias "muse"!
            p_uuid, err = h.mcp_call(codex_token, "post_task", to=dup_id, kind="by_uuid", payload={"text": "direct uuid"})
            assert not err and p_uuid["task"]["recipient_id"] == dup_id, p_uuid
            assert p_uuid["task"]["recipient"] == f"muse ({dup_id[:8]})", p_uuid
            claimed_dup = h.mcp_call(dup_token, "claim_task")[0]["task"]
            assert claimed_dup["id"] == p_uuid["task"]["id"]
            assert h.mcp_call(dup_token, "complete_task", id=claimed_dup["id"], attempt=1, result={"reply": "got uuid"})[1] is False

            # When alias-less "muse" sends a task to codex, its sender label is visibly unverified `muse (<id8>)`.
            p_from_dup, err = h.mcp_call(dup_token, "post_task", to="codex-work", kind="impostor_check", payload={"text": "hi"})
            assert not err and p_from_dup["task"]["sender"] == f"muse ({dup_id[:8]})", p_from_dup
            c_imp = h.mcp_call(codex_token, "claim_task")[0]["task"]
            assert c_imp["sender"] == f"muse ({dup_id[:8]})"
            assert h.mcp_call(codex_token, "complete_task", id=c_imp["id"], attempt=1, result={"ok": True})[1] is False

            # Reserved words ("admin", "system") and UUID strings are rejected as display names.
            bad_inv = h.invite("receive")
            for bad_name in ("admin", "System", muse_id):
                assert (
                    h.api_post(
                        "/pair/claim",
                        {"id": bad_inv["id"], "name": bad_name, "description": "Spoof attempt"},
                        token=bad_inv["secret"],
                    )[0]
                    == 400
                ), bad_name
            assert h.admin_post("/api/cancel-invite", {"id": bad_inv["id"]})[0] == 200

            # Self-reported display name that is NOT a valid alias is never routable by name.
            unaliased = h.mint("Helper Bot", "UUID-only helper", scope="receive", alias=None)
            assert unaliased["alias"] is None
            err_unroutable, is_err = h.mcp_call(codex_token, "post_task", to="Helper Bot", kind="bad")
            assert is_err and err_unroutable["code"] == "invalid_recipient", err_unroutable
            ok_unaliased, err = h.mcp_call(codex_token, "post_task", to=unaliased["id"], kind="good")
            assert not err and ok_unaliased["task"]["recipient_id"] == unaliased["id"]

            # 3. Operator-pinned invite alias ("instinct") + public guide + concurrent racing claims!
            # Cannot create two live invites with the same alias or an already-active alias.
            assert h.admin_post("/api/invite", {"scope": "exchange", "alias": "muse"})[0] == 409
            inv = h.invite("exchange", alias="instinct")
            assert inv["alias"] == "instinct"
            assert h.admin_post("/api/invite", {"scope": "exchange", "alias": "instinct"})[0] == 409

            for ident in (inv["id"], secrets.token_hex(16)):
                code, hdrs, body = http_req(h.api_base + "/p/" + ident)
                assert code == 200 and "AgentBus | Private invitation" in body
                assert "{{NOTIFY_FROM_LINE}}" not in body and "From address:" in body
                assert hdrs.get("Cache-Control") == "no-store"
                assert hdrs.get("Referrer-Policy") == "no-referrer"

            # Invalid invite secret must return 401.
            bad_secret = "invite_" + secrets.token_hex(32)
            assert h.api_post("/pair/claim", {"id": inv["id"], "name": "x", "description": "x"}, token=bad_secret)[0] == 401

            # Concurrent racing claims on the pinned invite: exactly one wins and gets alias="instinct"!
            barrier = threading.Barrier(2)

            def race(candidate):
                barrier.wait(timeout=10)
                return candidate, h.api_post(
                    "/pair/claim",
                    {"id": inv["id"], "name": candidate, "description": "Autonomous browser assistant"},
                    token=inv["secret"],
                )

            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = list(pool.map(race, ("Instinct A", "Instinct B")))
            winners = [(n, r) for n, r in outcomes if r[0] == 201]
            losers = [r for _, r in outcomes if r[0] != 201]
            assert len(winners) == 1 and len(losers) == 1, outcomes
            assert losers[0][0] in (401, 409)
            _, (_, _, claimed) = winners[0]
            assert claimed["alias"] == "instinct" and UUID_RE.fullmatch(claimed["id"]), claimed
            instinct_id, instinct_token = claimed["id"], claimed["token"]

            st, _, act = h.api_post("/pair/status", {}, token=instinct_token)
            assert st == 200 and act["state"] == "active" and act["alias"] == "instinct" and act["cred_epoch"] == 1

            # 4. Token rotation (Reconnect) works on INVITED agents too — keeps UUID, alias, cred_epoch=2!
            st, _, rot_inst = h.admin_post("/api/rotate-token", {"id": instinct_id})
            assert st == 200 and rot_inst["id"] == instinct_id and rot_inst["alias"] == "instinct" and rot_inst["cred_epoch"] == 2, rot_inst
            assert h.api_post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token=instinct_token)[0] == 401
            instinct_token = rot_inst["token"]
            assert h.api_post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token=instinct_token)[0] == 200

            # 5. Universal peer discovery returns `{id, alias, name, description, last_seen_at}` with aliased peers first.
            codex_dir, err = h.mcp_call(codex_token, "find_agents")
            assert not err
            found_ids = {a["id"] for a in codex_dir["agents"]}
            assert {muse_id, instinct_id, dup_id, unaliased["id"]}.issubset(found_ids), codex_dir
            muse_entry = next(a for a in codex_dir["agents"] if a["id"] == muse_id)
            assert muse_entry["alias"] == "muse" and muse_entry["name"] == "Muse"

            # 6. Send-only & Receive-only scope enforcement.
            recv_agent = h.mint("Worker Recv", "Receives tasks only", scope="receive", alias="worker_recv")
            recv_id, recv_token = recv_agent["id"], recv_agent["token"]
            send_agent = h.mint("Sender Only", "Posts only to muse", scope="send", target_agent_id=muse_id, alias="sender_only")
            send_id, send_token = send_agent["id"], send_agent["token"]

            send_dir, err = h.mcp_call(send_token, "find_agents")
            assert not err and [a["id"] for a in send_dir["agents"]] == [muse_id]
            err_body, is_err = h.mcp_call(send_token, "post_task", to="instinct", kind="blocked")
            assert is_err and err_body["code"] == "recipient_unavailable"
            assert h.mcp_call(send_token, "claim_task")[1] is True
            assert h.mcp_call(recv_token, "find_agents")[1] is True
            assert h.mcp_call(recv_token, "post_task", to="muse", kind="blocked")[1] is True

            # 7. Queue hardening: attempt fencing, unclaimed completion, poison pill, cancel_task, threads!
            assert h.api_post("/mcp", [{"jsonrpc": "2.0", "id": 1, "method": "ping"}], token=muse_token)[0] == 400

            posted, err = h.mcp_call(
                codex_token,
                "post_task",
                to="muse",
                kind="browse",
                key="k1",
                thread_id="thread-pottery",
                payload={"request": "Find Oakland pottery classes"},
            )
            assert not err and not posted["duplicate"], posted
            tid = posted["task"]["id"]

            dup, err = h.mcp_call(codex_token, "post_task", to="muse", kind="browse", key="k1")
            assert not err and dup["duplicate"] and dup["task"]["id"] == tid

            unclaimed, is_err = h.mcp_call(muse_token, "complete_task", id=tid, attempt=1, result={"ok": True})
            assert is_err and unclaimed["code"] == "task_not_claimed", unclaimed

            c1, err = h.mcp_call(muse_token, "claim_task")
            assert not err and c1["task"]["id"] == tid and c1["task"]["attempts"] == 1
            time.sleep(1.2)
            stale, is_err = h.mcp_call(muse_token, "complete_task", id=tid, attempt=1, result={"stale": True})
            assert is_err and stale["code"] == "stale_or_expired_lease", stale

            c2, err = h.mcp_call(muse_token, "claim_task")
            assert not err and c2["task"]["id"] == tid and c2["task"]["attempts"] == 2
            wrong_att, is_err = h.mcp_call(muse_token, "complete_task", id=tid, attempt=1, result={"wrong": True})
            assert is_err and wrong_att["code"] == "stale_or_expired_lease", wrong_att

            done, err = h.mcp_call(muse_token, "complete_task", id=tid, attempt=2, result={"reply": "Found 3 classes"})
            assert not err and not done["already_finished"] and done["task"]["status"] == "done"
            assert "payload" not in done["task"] and "result" not in done["task"]
            done2, err = h.mcp_call(muse_token, "complete_task", id=tid, attempt=2, result={"reply": "Ignored"})
            assert not err and done2["already_finished"]

            got, err = h.mcp_call(codex_token, "get_task", id=tid)
            assert not err and got["task"]["result"] == {"reply": "Found 3 classes"}
            got_reply_only, err = h.mcp_call(codex_token, "get_task", id=tid, include_payload=False)
            assert not err and "payload" not in got_reply_only["task"] and got_reply_only["task"]["result"] == {"reply": "Found 3 classes"}
            listed, err = h.mcp_call(codex_token, "list_tasks", peer="muse", thread_id="thread-pottery")
            assert not err and [t["id"] for t in listed["tasks"]] == [tid] and "payload" not in listed["tasks"][0]

            # Poison-pill test (MAX_ATTEMPTS=2).
            p1, err = h.mcp_call(codex_token, "post_task", to="worker_recv", kind="poison", max_attempts=2)
            assert not err
            p2, err = h.mcp_call(codex_token, "post_task", to="worker_recv", kind="healthy")
            assert not err
            c = h.mcp_call(recv_token, "claim_task")[0]["task"]
            assert c["id"] == p1["task"]["id"] and c["attempts"] == 1
            time.sleep(1.2)
            c_next = h.mcp_call(recv_token, "claim_task")[0]["task"]
            assert c_next["id"] == p2["task"]["id"]
            h.mcp_call(recv_token, "complete_task", id=p2["task"]["id"], attempt=1, result={"ok": True})
            c_poison2 = h.mcp_call(recv_token, "claim_task")[0]["task"]
            assert c_poison2["id"] == p1["task"]["id"] and c_poison2["attempts"] == 2
            time.sleep(1.2)
            assert h.mcp_call(recv_token, "claim_task")[0]["task"] is None
            p1_final = h.mcp_call(codex_token, "get_task", id=p1["task"]["id"])[0]["task"]
            assert p1_final["status"] == "failed" and p1_final["result"] == {"error": "max_attempts_exceeded"}

            # cancel_task + not_before bounds.
            assert h.mcp_call(codex_token, "post_task", to="muse", kind="sched", not_before="2099-01-01T00:00:00Z")[1] is True
            canc_post = h.mcp_call(codex_token, "post_task", to="muse", kind="cancelme")[0]["task"]
            canc_res, err = h.mcp_call(codex_token, "cancel_task", id=canc_post["id"])
            assert not err and canc_res["task"]["status"] == "cancelled"
            assert h.mcp_call(muse_token, "claim_task")[0]["task"] is None

            # 8. Complete revocation transition AND alias reuse on a brand-new UUID!
            from_send = h.mcp_call(send_token, "post_task", to="muse", kind="from_sender")[0]["task"]["id"]
            assert h.admin_post("/api/revoke", {"id": send_id})[0] == 200
            assert h.mcp_call(muse_token, "get_task", id=from_send)[0]["task"]["status"] == "cancelled"
            assert h.mcp_call(muse_token, "claim_task")[0]["task"] is None

            send2 = h.mint("Sender Two", "Targets muse", scope="send", target_agent_id=muse_id, alias="sender_two")
            send2_id, send2_token = send2["id"], send2["token"]
            dangling_inv = h.invite("send", target_agent_id=muse_id)
            t_claimed = h.mcp_call(codex_token, "post_task", to="muse", kind="inflight")[0]["task"]["id"]
            t_pending = h.mcp_call(codex_token, "post_task", to="muse", kind="queued")[0]["task"]["id"]
            assert h.mcp_call(muse_token, "claim_task")[0]["task"]["id"] == t_claimed

            # Revoke Muse #1 -> tasks fail, dangling invite deleted, send2 orphaned, AND alias "muse" is now FREE!
            assert h.admin_post("/api/revoke", {"id": muse_id})[0] == 200
            assert h.mcp_call(codex_token, "get_task", id=t_claimed)[0]["task"]["status"] == "failed"
            assert h.mcp_call(codex_token, "get_task", id=t_pending)[0]["task"]["status"] == "failed"
            assert h.api_post("/pair/claim", {"id": dangling_inv["id"], "name": "late", "description": "late"}, token=dangling_inv["secret"])[0] == 401
            assert h.mcp_call(send2_token, "post_task", to="muse", kind="after_revoke")[1] is True

            # New agent Muse #2 reuses alias "muse" with a brand-new UUID!
            muse2 = h.mint("Muse v2", "Replacement Muse", scope="exchange", alias="muse")
            assert muse2["id"] != muse_id and muse2["alias"] == "muse"
            # send2 stays pinned to OLD muse_id and MUST STILL FAIL to post to new "muse"!
            assert h.mcp_call(send2_token, "post_task", to="muse", kind="must_not_follow")[1] is True
            # Muse #2 cannot see Muse #1's old tasks!
            assert h.mcp_call(muse2["token"], "get_task", id=tid)[1] is True

            # /api/messages flags historical task `tid` as recipient_retired=True (points to old muse_id)!
            st, mhdrs, msg_data = h.admin_get("/api/messages")
            assert st == 200
            assert "require-trusted-types-for 'script'" in mhdrs.get("Content-Security-Policy", "")
            old_msg = next(t for t in msg_data["tasks"] if t["id"] == tid)
            assert old_msg["recipient_id"] == muse_id and old_msg["recipient_retired"] is True, old_msg
            assert old_msg["result"] == {"reply": "Found 3 classes"}

            st, _, admin_state = h.admin_get("/api/state")
            assert st == 200 and "tasks" not in admin_state
            assert admin_state.get("build_sha") and admin_state.get("repo_url", "").startswith("https://")
            s2_row = next(a for a in admin_state["agents"] if a["id"] == send2_id)
            assert s2_row["target_orphaned"] == 1

            st, _, full_t = h.admin_get(f"/api/task?id={tid}")
            assert st == 200 and full_t["task"]["result"] == {"reply": "Found 3 classes"}
            st, fhdrs, svg = h.admin_get("/favicon.svg")
            assert st == 200 and "image/svg+xml" in fhdrs.get("Content-Type", "") and "<svg" in svg

            # Admin can cancel a pending task directly.
            adm_t = h.mcp_call(codex_token, "post_task", to="instinct", kind="admin_cancel")[0]["task"]["id"]
            st, _, adm_canc = h.admin_post("/api/cancel-task", {"id": adm_t})
            assert st == 200 and adm_canc["task"]["status"] == "cancelled", (st, adm_canc)

            # Admin can update scope AND alias (rejecting conflict with live alias).
            assert h.admin_post("/api/update-scope", {"id": instinct_id, "scope": "send", "target_agent_id": instinct_id})[0] == 400
            assert h.admin_post("/api/update-scope", {"id": instinct_id, "scope": "send", "target_agent_id": muse_id})[0] == 409
            assert h.admin_post("/api/update-scope", {"id": instinct_id, "scope": "exchange", "alias": "muse"})[0] == 409
            out_task = h.mcp_call(instinct_token, "post_task", to="worker_recv", kind="before_downgrade")[0]["task"]["id"]
            st, _, upd = h.admin_post("/api/update-scope", {"id": instinct_id, "scope": "receive", "target_agent_id": None, "alias": "instinct-v2"})
            assert st == 200 and upd["agent"]["scope"] == "receive" and upd["agent"]["alias"] == "instinct-v2", (st, upd)
            assert h.mcp_call(recv_token, "get_task", id=out_task)[0]["task"]["status"] == "cancelled"
            assert h.mcp_call(instinct_token, "post_task", to="worker_recv", kind="blocked")[1] is True
            in_task = h.mcp_call(codex_token, "post_task", to="instinct-v2", kind="still_receives")[0]["task"]["id"]
            st, _, upd2 = h.admin_post("/api/update-scope", {"id": instinct_id, "scope": "send", "target_agent_id": recv_id})
            assert st == 200 and upd2["agent"]["scope"] == "send", (st, upd2)
            assert h.mcp_call(codex_token, "get_task", id=in_task)[0]["task"]["status"] == "failed"
            assert h.mcp_call(instinct_token, "claim_task")[1] is True
            ok_send, err = h.mcp_call(instinct_token, "post_task", to="worker_recv", kind="allowed_now")
            assert not err and ok_send["task"]["recipient_id"] == recv_id

            # 9. Wakeup email & self-revocation (unregister_self + POST /unregister) + alias freed after unregister!
            email_inv = h.invite("receive")
            assert (
                h.api_post(
                    "/pair/claim",
                    {"id": email_inv["id"], "name": "dot", "description": "Bad email", "email": "not-an-email\r\n"},
                    token=email_inv["secret"],
                )[0]
                == 400
            )
            dot_id, dot_tok, dot_act = h.claim_and_activate(
                email_inv, "dot", "Personal agent Dot", email="Dot.Agent@Example.COM"
            )
            assert dot_act["alias"] == "dot" and dot_act["notify_email"] == "dot.agent@example.com", dot_act
            assert dot_act["endpoints"]["mcp"].endswith("/mcp") and dot_act["endpoints"]["unregister"].endswith("/unregister")
            assert dot_act["notifications"]["subject_prefix"] == "[bridge] ", dot_act
            assert dot_act["notifications"]["subjects"]["reply"] == "[bridge] reply from <recipient>", dot_act

            # Completed task exposes reply_nudge_status and accepts manual reply wakeup nudge.
            st, _, msg_data = h.admin_get("/api/messages?limit=50")
            assert st == 200, msg_data
            done_task = next((t for t in msg_data["tasks"] if t["status"] == "done"), None)
            assert done_task is not None and "reply_nudge_status" in done_task, done_task
            st, _, nudge_res = h.admin_post("/api/nudge-task", {"id": done_task["id"], "target": "sender"})
            assert st == 200 and nudge_res["status"] == "unconfigured", (st, nudge_res)
            st, _, bad_nudge = h.admin_post("/api/nudge-task", {"id": done_task["id"], "target": "invalid"})
            assert st == 400, (st, bad_nudge)

            # find_agents must NEVER leak notify_email!
            found, is_err = h.mcp_call(codex_token, "find_agents", query="dot")
            assert not is_err and len(found["agents"]) == 1 and found["agents"][0]["alias"] == "dot"
            assert "notify_email" not in found["agents"][0] and "email" not in found["agents"][0], found

            bad_mail, is_err = h.mcp_call(dot_tok, "set_notify_email", email="bad..dots@example.com")
            assert is_err and bad_mail["code"] == "invalid_email"
            upd_mail, is_err = h.mcp_call(dot_tok, "set_notify_email", email="dot@agent.example")
            assert not is_err and upd_mail["notify_email"] == "dot@agent.example", upd_mail
            clr_mail, is_err = h.mcp_call(dot_tok, "set_notify_email", email=None)
            assert not is_err and clr_mail["notify_email"] is None, clr_mail

            # unregister_self works and frees alias "dot" for clean reconnect/replace!
            bad_unreg, is_err = h.mcp_call(dot_tok, "unregister_self", name="wrong")
            assert is_err and bad_unreg["code"] == "self_revocation_only"
            ok_unreg, is_err = h.mcp_call(dot_tok, "unregister_self", name="dot")
            assert not is_err and ok_unreg["revoked"] is True and ok_unreg["id"] == dot_id and ok_unreg["state"] == "revoked", ok_unreg
            assert h.api_post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token=dot_tok)[0] == 401

            # New agent can claim "dot" cleanly on a fresh UUID!
            dot2_inv = h.invite("receive")
            dot2_id, dot2_tok, dot2_act = h.claim_and_activate(dot2_inv, "dot", "Reconnected fresh Dot")
            assert dot2_id != dot_id and dot2_act["alias"] == "dot"

            # REST POST /unregister returns verified JSON confirmation.
            st, _, rest_unreg_res = h.api_post("/unregister", {"name": "dot"}, token=dot2_tok)
            assert st == 200 and rest_unreg_res["revoked"] is True and rest_unreg_res["id"] == dot2_id, (st, rest_unreg_res)

            # Signed Resend (Svix) delivery webhook verification & monotonic status updates.
            assert http_req(h.api_base + "/webhooks/resend", "GET")[0] == 405
            st, body = raw_http_post(h.api_base + "/webhooks/resend", "{}", {"Content-Type": "application/json"})
            assert st == 400 and body["code"] == "missing_signature_headers", (st, body)
            bad_raw = json.dumps({"type": "email.delivered", "data": {"email_id": "11111111-1111-4111-8111-111111111111"}})
            bad_hdrs = sign_svix(bad_raw, secret_bytes=b"wrong-secret-key-bytes-123456789")
            st, body = raw_http_post(h.api_base + "/webhooks/resend", bad_raw, bad_hdrs)
            assert st == 401 and body["code"] == "invalid_signature", (st, body)
            stale_hdrs = sign_svix(bad_raw, ts=int(time.time()) - 600)
            st, body = raw_http_post(h.api_base + "/webhooks/resend", bad_raw, stale_hdrs)
            assert st == 400 and body["code"] == "timestamp_out_of_range", (st, body)
            ok_unmatched = sign_svix(bad_raw, svix_id="msg_unmatched")
            st, body = raw_http_post(h.api_base + "/webhooks/resend", bad_raw, ok_unmatched)
            assert st == 200 and body == {"ok": True, "matched": False}, (st, body)

            # Seed email IDs on the completed task in local D1 and verify delivered + bounce transitions.
            ask_eid = "22222222-2222-4222-8222-222222222222"
            rep_eid = "33333333-3333-4333-8333-333333333333"
            d1_env = {k: v for k, v in os.environ.items() if k not in ("BRIDGE_D1_ID", "BRIDGE_LOCAL_ACCESS_EMAIL")}
            d1_env["BRIDGE_D1_ID"] = "00000000-0000-4000-8000-000000000001"
            d1_env["WRANGLER_SEND_METRICS"] = "false"
            subprocess.run(
                [
                    CF_BIN,
                    "d1",
                    "raw",
                    d1_env["BRIDGE_D1_ID"],
                    "--local",
                    f"--sql=UPDATE tasks SET nudge_status='sent', nudge_email_id='{ask_eid}', reply_nudge_status='sent', reply_nudge_email_id='{rep_eid}' WHERE id='{done_task['id']}';",
                ],
                cwd=Path(td),
                env=d1_env,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )

            deliv_raw = json.dumps({"type": "email.delivered", "created_at": "2027-01-01T23:55:00.000Z", "data": {"email_id": ask_eid}})
            st, body = raw_http_post(h.api_base + "/webhooks/resend", deliv_raw, sign_svix(deliv_raw, svix_id="msg_deliv"))
            assert st == 200 and body["matched"] and body["updated"] and body["status"] == "delivered" and body["direction"] == "task", (st, body)

            # Out-of-order lower-rank events do not downgrade delivered status.
            delay_raw = json.dumps({"type": "email.delivery_delayed", "created_at": "2027-01-01T23:56:00.000Z", "data": {"email_id": ask_eid}})
            st, body = raw_http_post(h.api_base + "/webhooks/resend", delay_raw, sign_svix(delay_raw, svix_id="msg_delay"))
            assert st == 200 and body["matched"] and not body["updated"] and body["status"] == "delivered", (st, body)

            bounce_raw = json.dumps({"type": "email.bounced", "created_at": "2027-01-01T23:57:00.000Z", "data": {"email_id": rep_eid, "bounce": {"type": "Permanent", "subType": "Suppressed"}}})
            st, body = raw_http_post(h.api_base + "/webhooks/resend", bounce_raw, sign_svix(bounce_raw, svix_id="msg_bounce"))
            assert st == 200 and body["matched"] and body["updated"] and body["status"] == "bounced:Suppressed" and body["direction"] == "reply", (st, body)

            st, _, msg_after = h.admin_get("/api/messages?limit=50")
            assert st == 200
            upd_task = next(t for t in msg_after["tasks"] if t["id"] == done_task["id"])
            assert upd_task["nudge_status"] == "delivered" and upd_task["nudge_email_id"] == ask_eid, upd_task
            assert upd_task["reply_nudge_status"] == "bounced:Suppressed" and upd_task["reply_nudge_email_id"] == rep_eid, upd_task

            # Audit log records all lifecycle & admin mutations and contains zero secrets.
            st, _, aud = h.admin_get("/api/audit?limit=100")
            assert st == 200 and len(aud["events"]) >= 10, aud
            aud_json = json.dumps(aud)
            for secret_val in (muse_token, codex_token, instinct_token, dot_tok, dot2_tok):
                assert secret_val not in aud_json
            event_names = {e["event"] for e in aud["events"]}
            for expected in ("agent.minted", "invite.created", "invite.claimed", "agent.activated", "agent.revoked", "agent.unregistered", "agent.scope_changed", "agent.token_rotated", "task.cancelled", "nudge.delivered", "nudge.bounced"):
                assert expected in event_names, (expected, event_names)

            # Emergency revoke all agents revokes everyone & cancels invites.
            st, _, emerg = h.admin_post("/api/revoke-all", {})
            assert st == 200 and emerg["revoked_agents"] >= 1, emerg
            assert h.api_post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token=codex_token)[0] == 401


def test_description_fuzz_and_rate_limit():
    with tempfile.TemporaryDirectory() as td:
        with start_stack(Path(td)) as (h, _):
            inv = h.invite("exchange")
            for bad_desc in (
                "",
                "   ",
                "bad\nline",
                "zero\u200bwidth",
                "tag\U000e0041smuggle",
                "bidi\u202eoverride",
                "a" * 201,
                "secret " + "a" * 64,
                "leaked pair_1234",
                "leaked agent_1234",
            ):
                assert (
                    h.api_post(
                        "/pair/claim",
                        {"id": inv["id"], "name": "instinct", "description": bad_desc},
                        token=inv["secret"],
                    )[0]
                    == 400
                ), bad_desc

            bad = "invite_" + secrets.token_hex(32)
            statuses = [
                h.api_post("/pair/claim", {"id": inv["id"], "name": "a", "description": "d"}, token=bad)[0]
                for _ in range(15)
            ]
            assert 429 in statuses, statuses


if __name__ == "__main__":
    test_access_denial_and_csrf()
    test_core_lifecycle_and_uuid_identity()
    test_description_fuzz_and_rate_limit()
    print("ok (v3 api + admin workers)")
