"""End-to-end black-box tests for Agent Task Bridge v2 (API Worker + Admin Worker + local D1)."""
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
    def __init__(self, api_base, admin_base, reg_token):
        self.api_base = api_base
        self.admin_base = admin_base
        self.reg_token = reg_token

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

    def invite(self, scope, target_agent_id=None):
        status, _, data = self.admin_post("/api/invite", {"scope": scope, "target_agent_id": target_agent_id})
        assert status == 201, ("invite", status, data)
        inv_id, secret = data["link"].split("/p/")[1].split("#")
        return {"id": inv_id, "secret": secret, "link": data["link"], "expires_at": data["expires_at"]}

    def mint(self, name, description, scope="exchange", target_agent_id=None, ttl_days=None):
        status, _, data = self.admin_post(
            "/api/mint",
            {
                "name": name,
                "description": description,
                "scope": scope,
                "target_agent_id": target_agent_id,
                "ttl_days": ttl_days,
            },
        )
        assert status == 201, ("mint", status, data)
        return data

    def claim_and_activate(self, inv, name, description):
        status, _, claimed = self.api_post(
            "/pair/claim",
            {"id": inv["id"], "name": name, "description": description},
            token=inv["secret"],
        )
        assert status == 201 and claimed["state"] == "pending", (status, claimed)
        token = claimed["token"]
        assert re.fullmatch(r"pair_[0-9a-f]{64}", token)
        # Pending token must not reach /mcp, /api/*, or /unregister.
        assert self.api_post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token=token)[0] == 401
        assert self.api_post("/api/list_tasks", {}, token=token)[0] == 401
        assert self.api_post("/unregister", {"name": name}, token=token)[0] == 401
        status, _, active = self.api_post("/pair/status", {}, token=token)
        assert status == 200 and active["state"] == "active", (status, active)
        return claimed["id"], token


@contextmanager
def start_stack(root, *, lease_seconds="1", access_email=OWNER_EMAIL, ui_owner=OWNER_EMAIL, reg_token=None):
    stage_project(root)
    persist = root / ".state"
    reg = reg_token if reg_token is not None else secrets.token_hex(32)
    (root / ".dev.vars").write_text(
        f"REGISTRATION_TOKEN={reg}\nUI_OWNER={ui_owner}\nLEASE_SECONDS={lease_seconds}\nMAX_ATTEMPTS=2\n"
    )
    base_env = {k: v for k, v in os.environ.items() if k not in ("BRIDGE_D1_ID", "BRIDGE_LOCAL_ACCESS_EMAIL")}
    base_env["BRIDGE_D1_ID"] = "00000000-0000-4000-8000-000000000001"
    base_env["WRANGLER_SEND_METRICS"] = "false"

    # Apply all v2 D1 migrations in order locally before starting Workers.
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
            yield BridgeHarness(api_base, admin_base, reg), persist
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
        # Valid owner: check security headers, CSRF, method restrictions, and no /admin on API Worker.
        with start_stack(Path(td)) as (h, _):
            code, hdrs, html = h.admin_get("/")
            assert code == 200 and "Agent Task Bridge" in html
            assert "default-src 'self'" in hdrs.get("Content-Security-Policy", "")
            assert hdrs.get("Cross-Origin-Resource-Policy") == "same-origin"
            assert hdrs.get("Cross-Origin-Opener-Policy") == "same-origin"

            # Cross-origin POST, bad Content-Type, bad Sec-Fetch-Site, and PUT/DELETE must fail.
            assert h.admin_post("/api/invite", {"scope": "exchange"}, {"Origin": "https://evil.example"})[0] == 403
            assert h.admin_post("/api/invite", {"scope": "exchange"}, {"Content-Type": "text/plain"})[0] == 403
            assert h.admin_post("/api/invite", {"scope": "exchange"}, {"Sec-Fetch-Site": "cross-site"})[0] == 403
            assert http_req(h.admin_base + "/api/invite", "DELETE")[0] == 405

            # Public API Worker must have NO /admin/* or /pair/admin/* routes.
            assert h.api_post("/admin/invite", {"scope": "exchange"})[0] == 404
            assert h.api_post("/pair/admin/invite", {"scope": "exchange"})[0] == 404


def test_core_lifecycle_and_security():
    with tempfile.TemporaryDirectory() as td:
        with start_stack(Path(td), lease_seconds="1") as (h, _):
            # 1. Mint Muse directly as a connector token.
            muse = h.mint("muse", "Personal assistant with web research", scope="exchange", ttl_days=30)
            muse_id, muse_token = muse["id"], muse["token"]
            assert re.fullmatch(r"pair_[0-9a-f]{64}", muse_token)
            assert muse["expires_at"] is not None

            # 2. Local registration via /register with description.
            st, _, local = h.api_post(
                "/register",
                {"name": "codex-work-1", "description": "Local coding assistant"},
                token=h.reg_token,
            )
            assert st == 201 and local["name"] == "codex-work-1", (st, local)
            local_token = local["token"]

            # 3. Invite guide (public, no oracle) + description fuzz + name collision preserves invite!
            inv = h.invite("exchange")
            for ident in (inv["id"], secrets.token_hex(16)):
                code, hdrs, body = http_req(h.api_base + "/p/" + ident)
                assert code == 200 and "Agent Task Bridge | Private invitation" in body
                assert hdrs.get("Cache-Control") == "no-store"
                assert hdrs.get("Referrer-Policy") == "no-referrer"

            # Invalid invite secret must return 401 even for existing name (no name oracle).
            bad_secret = "invite_" + secrets.token_hex(32)
            assert h.api_post("/pair/claim", {"id": inv["id"], "name": "muse", "description": "x"}, token=bad_secret)[0] == 401

            # Name collision ('muse' already taken) -> 409, and invite MUST survive for retry!
            assert h.api_post("/pair/claim", {"id": inv["id"], "name": "MUSE", "description": "Collides"}, token=inv["secret"])[0] == 400  # uppercase rejected
            assert h.api_post("/pair/claim", {"id": inv["id"], "name": "muse", "description": "Collides"}, token=inv["secret"])[0] == 409

            # Concurrent racing claims on the surviving invite: exactly one wins!
            barrier = threading.Barrier(2)

            def race(candidate):
                barrier.wait(timeout=10)
                return candidate, h.api_post(
                    "/pair/claim",
                    {"id": inv["id"], "name": candidate, "description": "Autonomous browser assistant"},
                    token=inv["secret"],
                )

            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = list(pool.map(race, ("instinct_a", "instinct_b")))
            winners = [(n, r) for n, r in outcomes if r[0] == 201]
            losers = [r for _, r in outcomes if r[0] != 201]
            assert len(winners) == 1 and len(losers) == 1, outcomes
            assert losers[0][0] in (401, 409)
            instinct_name, (_, _, claimed) = winners[0]
            instinct_id, instinct_token = claimed["id"], claimed["token"]

            # Activate instinct.
            st, _, act = h.api_post("/pair/status", {}, token=instinct_token)
            assert st == 200 and act["state"] == "active"

            # 4. Universal peer reachability: all active exchange agents are equal peers;
            #    scope governs direction (self is never returned).
            local_dir, err = h.mcp_call(local_token, "find_agents")
            assert not err and {a["name"] for a in local_dir["agents"]} == {"muse", instinct_name}, local_dir
            muse_dir, err = h.mcp_call(muse_token, "find_agents")
            assert not err and {a["name"] for a in muse_dir["agents"]} == {"codex-work-1", instinct_name}, muse_dir

            # 5. Send-only & Receive-only scope enforcement.
            recv_inv = h.invite("receive")
            recv_id, recv_token = h.claim_and_activate(recv_inv, "worker_recv", "Receives tasks only")
            send_inv = h.invite("send", target_agent_id=muse_id)
            send_id, send_token = h.claim_and_activate(send_inv, "sender_only", "Posts only to muse")

            send_dir, err = h.mcp_call(send_token, "find_agents")
            assert not err and [a["name"] for a in send_dir["agents"]] == ["muse"]
            err_body, is_err = h.mcp_call(send_token, "post_task", to=instinct_name, kind="blocked")
            assert is_err and err_body["code"] == "recipient_unavailable"
            assert h.mcp_call(send_token, "claim_task")[1] is True
            assert h.mcp_call(recv_token, "find_agents")[1] is True
            assert h.mcp_call(recv_token, "post_task", to="muse", kind="blocked")[1] is True

            # 6. Queue hardening: attempt fencing, unclaimed completion, poison pill, cancel_task, threads!
            # Reject JSON-RPC batch arrays (MCP 2025-06-18).
            assert h.api_post("/mcp", [{"jsonrpc": "2.0", "id": 1, "method": "ping"}], token=muse_token)[0] == 400

            # Local posts task to Muse with thread_id + key.
            posted, err = h.mcp_call(
                local_token,
                "post_task",
                to="muse",
                kind="browse",
                key="k1",
                thread_id="thread-pottery",
                payload={"request": "Find Oakland pottery classes"},
            )
            assert not err and not posted["duplicate"], posted
            tid = posted["task"]["id"]

            # Idempotent retry returns same task.
            dup, err = h.mcp_call(local_token, "post_task", to="muse", kind="browse", key="k1")
            assert not err and dup["duplicate"] and dup["task"]["id"] == tid

            # Completing an unclaimed pending task MUST fail!
            unclaimed, is_err = h.mcp_call(muse_token, "complete_task", id=tid, attempt=1, result={"ok": True})
            assert is_err and unclaimed["code"] == "task_not_claimed", unclaimed

            # Claim attempt 1, wait for 1s lease to expire, re-claim attempt 2.
            c1, err = h.mcp_call(muse_token, "claim_task")
            assert not err and c1["task"]["id"] == tid and c1["task"]["attempts"] == 1
            time.sleep(1.2)
            # Completing expired lease attempt 1 MUST fail!
            stale, is_err = h.mcp_call(muse_token, "complete_task", id=tid, attempt=1, result={"stale": True})
            assert is_err and stale["code"] == "stale_or_expired_lease", stale

            c2, err = h.mcp_call(muse_token, "claim_task")
            assert not err and c2["task"]["id"] == tid and c2["task"]["attempts"] == 2
            # Wrong attempt (1) while attempt 2 is active MUST fail!
            wrong_att, is_err = h.mcp_call(muse_token, "complete_task", id=tid, attempt=1, result={"wrong": True})
            assert is_err and wrong_att["code"] == "stale_or_expired_lease", wrong_att

            # Correct attempt (2) succeeds with compact confirmation (no echoed payload/result by default) and is idempotent!
            done, err = h.mcp_call(muse_token, "complete_task", id=tid, attempt=2, result={"reply": "Found 3 classes"})
            assert not err and not done["already_finished"] and done["task"]["status"] == "done"
            assert "payload" not in done["task"] and "result" not in done["task"]
            done2, err = h.mcp_call(muse_token, "complete_task", id=tid, attempt=2, result={"reply": "Ignored"})
            assert not err and done2["already_finished"]

            # Local sender reads reply (both full and compact include_payload=False) and filters list_tasks (compact summaries by default).
            got, err = h.mcp_call(local_token, "get_task", id=tid)
            assert not err and got["task"]["result"] == {"reply": "Found 3 classes"}
            got_reply_only, err = h.mcp_call(local_token, "get_task", id=tid, include_payload=False)
            assert not err and "payload" not in got_reply_only["task"] and got_reply_only["task"]["result"] == {"reply": "Found 3 classes"}
            listed, err = h.mcp_call(local_token, "list_tasks", peer="muse", thread_id="thread-pottery")
            assert not err and [t["id"] for t in listed["tasks"]] == [tid] and "payload" not in listed["tasks"][0]

            # 7. Poison-pill test (MAX_ATTEMPTS=2): poison task fails after 2 expired leases and unblocks healthy task.
            p1, err = h.mcp_call(local_token, "post_task", to=recv_id and "worker_recv", kind="poison", max_attempts=2)
            assert not err
            p2, err = h.mcp_call(local_token, "post_task", to="worker_recv", kind="healthy")
            assert not err
            c = h.mcp_call(recv_token, "claim_task")[0]["task"]
            assert c["id"] == p1["task"]["id"] and c["attempts"] == 1
            time.sleep(1.2)
            # Attempts ASC ordering gives healthy p2 first, or after p1 exhausts:
            c_next = h.mcp_call(recv_token, "claim_task")[0]["task"]
            assert c_next["id"] == p2["task"]["id"]  # attempts=0 prioritized ahead of retrying poison pill!
            h.mcp_call(recv_token, "complete_task", id=p2["task"]["id"], attempt=1, result={"ok": True})
            c_poison2 = h.mcp_call(recv_token, "claim_task")[0]["task"]
            assert c_poison2["id"] == p1["task"]["id"] and c_poison2["attempts"] == 2
            time.sleep(1.2)
            # Next claim sweeps expired poison pill to failed and returns null!
            assert h.mcp_call(recv_token, "claim_task")[0]["task"] is None
            p1_final = h.mcp_call(local_token, "get_task", id=p1["task"]["id"])[0]["task"]
            assert p1_final["status"] == "failed" and p1_final["result"] == {"error": "max_attempts_exceeded"}

            # 8. cancel_task + not_before bounds.
            assert h.mcp_call(local_token, "post_task", to="muse", kind="sched", not_before="2099-01-01T00:00:00Z")[1] is True
            canc_post = h.mcp_call(local_token, "post_task", to="muse", kind="cancelme")[0]["task"]
            canc_res, err = h.mcp_call(local_token, "cancel_task", id=canc_post["id"])
            assert not err and canc_res["task"]["status"] == "cancelled"
            assert h.mcp_call(muse_token, "claim_task")[0]["task"] is None

            # 9. Complete revocation transition (Daybreak #2 + Mythos #2):
            # Pending task FROM sender_only -> Muse, AND live claimed task TO Muse + pending task TO Muse + invite targeting Muse.
            from_send = h.mcp_call(send_token, "post_task", to="muse", kind="from_sender")[0]["task"]["id"]
            # Revoke sender_only -> its pending task must be cancelled!
            assert h.admin_post("/api/revoke", {"id": send_id})[0] == 200
            assert h.mcp_call(muse_token, "get_task", id=from_send)[0]["task"]["status"] == "cancelled"
            assert h.mcp_call(muse_token, "claim_task")[0]["task"] is None

            # Create a fresh send agent + unclaimed invite targeting Muse, plus pending & live claimed tasks to Muse.
            send2_inv = h.invite("send", target_agent_id=muse_id)
            send2_id, send2_token = h.claim_and_activate(send2_inv, "sender_two", "Targets muse")
            dangling_inv = h.invite("send", target_agent_id=muse_id)
            t_claimed = h.mcp_call(local_token, "post_task", to="muse", kind="inflight")[0]["task"]["id"]
            t_pending = h.mcp_call(local_token, "post_task", to="muse", kind="queued")[0]["task"]["id"]
            assert h.mcp_call(muse_token, "claim_task")[0]["task"]["id"] == t_claimed

            # Revoke Muse -> BOTH live claimed AND pending tasks fail, dangling invite deleted, send2 shows orphaned!
            assert h.admin_post("/api/revoke", {"id": muse_id})[0] == 200
            assert h.mcp_call(local_token, "get_task", id=t_claimed)[0]["task"]["status"] == "failed"
            assert h.mcp_call(local_token, "get_task", id=t_pending)[0]["task"]["status"] == "failed"
            assert h.api_post("/pair/claim", {"id": dangling_inv["id"], "name": "late", "description": "late"}, token=dangling_inv["secret"])[0] == 401
            assert h.mcp_call(send2_token, "post_task", to="muse", kind="after_revoke")[1] is True

            st, _, admin_state = h.admin_get("/api/state")
            assert st == 200 and "tasks" not in admin_state
            assert admin_state.get("build_sha") and admin_state.get("repo_url", "").startswith("https://")
            s2_row = next(a for a in admin_state["agents"] if a["id"] == send2_id)
            assert s2_row["target_orphaned"] == 1
            assert all(i["id"] != dangling_inv["id"] for i in admin_state["invites"])

            # Separate /api/messages & /api/task endpoints + /favicon.svg + require-trusted-types-for CSP.
            st, mhdrs, msg_data = h.admin_get("/api/messages")
            assert st == 200 and any(t["id"] == tid and t["result"] == {"reply": "Found 3 classes"} for t in msg_data["tasks"])
            assert "require-trusted-types-for 'script'" in mhdrs.get("Content-Security-Policy", "")
            st, _, full_t = h.admin_get(f"/api/task?id={tid}")
            assert st == 200 and full_t["task"]["result"] == {"reply": "Found 3 classes"}
            st, fhdrs, svg = h.admin_get("/favicon.svg")
            assert st == 200 and "image/svg+xml" in fhdrs.get("Content-Type", "") and "<svg" in svg

            # Admin can cancel a pending task directly via POST /api/cancel-task.
            adm_t = h.mcp_call(local_token, "post_task", to=instinct_name, kind="admin_cancel")[0]["task"]["id"]
            st, _, adm_canc = h.admin_post("/api/cancel-task", {"id": adm_t})
            assert st == 200 and adm_canc["task"]["status"] == "cancelled", (st, adm_canc)

            # Admin can change an active agent's scope after registration (POST /api/update-scope):
            assert h.admin_post("/api/update-scope", {"id": instinct_id, "scope": "send", "target_agent_id": instinct_id})[0] == 400
            assert h.admin_post("/api/update-scope", {"id": instinct_id, "scope": "send", "target_agent_id": muse_id})[0] == 409
            out_task = h.mcp_call(instinct_token, "post_task", to="worker_recv", kind="before_downgrade")[0]["task"]["id"]
            st, _, upd = h.admin_post("/api/update-scope", {"id": instinct_id, "scope": "receive", "target_agent_id": None})
            assert st == 200 and upd["agent"]["scope"] == "receive", (st, upd)
            assert h.mcp_call(recv_token, "get_task", id=out_task)[0]["task"]["status"] == "cancelled"
            assert h.mcp_call(instinct_token, "post_task", to="worker_recv", kind="blocked")[1] is True
            in_task = h.mcp_call(local_token, "post_task", to=instinct_name, kind="still_receives")[0]["task"]["id"]
            st, _, upd2 = h.admin_post("/api/update-scope", {"id": instinct_id, "scope": "send", "target_agent_id": recv_id})
            assert st == 200 and upd2["agent"]["scope"] == "send", (st, upd2)
            assert h.mcp_call(local_token, "get_task", id=in_task)[0]["task"]["status"] == "failed"
            assert h.mcp_call(instinct_token, "claim_task")[1] is True
            ok_send, err = h.mcp_call(instinct_token, "post_task", to="worker_recv", kind="allowed_now")
            assert not err and ok_send["task"]["recipient"] == "worker_recv"

            # Token rotation for minted agent invalidates old token and issues new working token.
            rot_agent = h.mint("rotatable", "Minted connector", scope="receive")
            st, _, rotated = h.admin_post("/api/rotate-token", {"id": rot_agent["id"]})
            assert st == 200 and rotated["token"] != rot_agent["token"]
            assert h.api_post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token=rot_agent["token"])[0] == 401
            assert h.api_post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token=rotated["token"])[0] == 200

            # Audit log records all lifecycle & admin mutations, contains zero secrets, and paginates via keyset cursor.
            st, _, aud = h.admin_get("/api/audit?limit=100")
            assert st == 200 and len(aud["events"]) >= 10, aud
            aud_json = json.dumps(aud)
            for secret_val in (muse_token, local_token, instinct_token, rotated["token"], h.reg_token):
                assert secret_val not in aud_json
            event_names = {e["event"] for e in aud["events"]}
            for expected in ("agent.minted", "agent.registered", "invite.created", "invite.claimed", "agent.activated", "agent.revoked", "agent.scope_changed", "agent.token_rotated", "task.cancelled"):
                assert expected in event_names, (expected, event_names)

            # Emergency revoke all external agents revokes external agents & invites, leaving local session intact!
            st, _, emerg = h.admin_post("/api/revoke-all-external", {})
            assert st == 200 and emerg["revoked_agents"] >= 1, emerg
            assert h.api_post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token=rotated["token"])[0] == 401
            assert h.api_post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token=local_token)[0] == 200

            # 10. Never-activated pending agent cancelled via Admin UI frees the name!
            pend_inv = h.invite("receive")
            st, _, pend = h.api_post(
                "/pair/claim", {"id": pend_inv["id"], "name": "temp_name", "description": "Pending"}, token=pend_inv["secret"]
            )
            assert st == 201
            assert h.admin_post("/api/revoke", {"id": pend["id"]})[0] == 200
            assert h.api_post("/pair/status", {}, token=pend["token"])[0] == 401
            # Name is freed because it never activated!
            reused_inv = h.invite("receive")
            # Claim with optional wakeup email (normalized to lowercase), reject invalid email, update/clear via MCP, and never leak in find_agents!
            assert (
                h.api_post(
                    "/pair/claim",
                    {"id": reused_inv["id"], "name": "temp_name", "description": "Bad email", "email": "not-an-email\r\n"},
                    token=reused_inv["secret"],
                )[0]
                == 400
            )
            st, _, claimed_email = h.api_post(
                "/pair/claim",
                {"id": reused_inv["id"], "name": "temp_name", "description": "Reused cleanly", "email": "Temp.Agent@Example.COM"},
                token=reused_inv["secret"],
            )
            assert st == 201 and claimed_email["notify_email"] == "temp.agent@example.com", claimed_email
            assert claimed_email["endpoints"]["unregister"].endswith("/unregister"), claimed_email
            assert claimed_email["endpoints"]["set_notify_email"].endswith("/api/set_notify_email"), claimed_email
            reused_tok = claimed_email["token"]
            st, _, act_email = h.api_post("/pair/status", {}, token=reused_tok)
            assert st == 200 and act_email["notify_email"] == "temp.agent@example.com", act_email
            assert act_email["endpoints"]["mcp"].endswith("/mcp") and act_email["endpoints"]["unregister"].endswith("/unregister"), act_email

            # find_agents must NEVER leak notify_email to peers!
            found, is_err = h.mcp_call(local_token, "find_agents", query="temp_name")
            assert not is_err and len(found["agents"]) == 1
            assert "notify_email" not in found["agents"][0] and "email" not in found["agents"][0], found

            # Admin state sees notify_email; MCP set_notify_email updates & clears it (rejecting invalid email).
            st, _, st_email = h.admin_get("/api/state")
            temp_row = next(a for a in st_email["agents"] if a["name"] == "temp_name")
            assert temp_row["notify_email"] == "temp.agent@example.com", temp_row

            bad_mail, is_err = h.mcp_call(reused_tok, "set_notify_email", email="bad..dots@example.com")
            assert is_err and bad_mail["code"] == "invalid_email", bad_mail
            upd_mail, is_err = h.mcp_call(reused_tok, "set_notify_email", email="dot@agent.example")
            assert not is_err and upd_mail == {"name": "temp_name", "notify_email": "dot@agent.example"}, upd_mail
            clr_mail, is_err = h.mcp_call(reused_tok, "set_notify_email", email=None)
            assert not is_err and clr_mail == {"name": "temp_name", "notify_email": None}, clr_mail

            # Admin can also set notify_email on existing active agent via /api/update-scope.
            st, _, upd_admin = h.admin_post(
                "/api/update-scope",
                {"id": temp_row["id"], "scope": "receive", "notify_email": "admin-set@agent.example"},
            )
            assert st == 200 and upd_admin["agent"]["notify_email"] == "admin-set@agent.example", upd_admin

            # Self-revocation via MCP tool `unregister_self` works, requires exact name, clears notify_email, and permanently reserves name!
            bad_unreg, is_err = h.mcp_call(reused_tok, "unregister_self", name="wrong")
            assert is_err and bad_unreg["code"] == "self_revocation_only", bad_unreg
            ok_unreg, is_err = h.mcp_call(reused_tok, "unregister_self", name="temp_name")
            assert not is_err and ok_unreg == {"revoked": True, "name": "temp_name", "state": "revoked"}, ok_unreg
            assert h.api_post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token=reused_tok)[0] == 401
            # Also verify REST POST /unregister returns verified JSON confirmation (200).
            rest_agent = h.mint("rest_unreg", "REST unregister test", scope="receive")
            st, _, rest_unreg_res = h.api_post("/unregister", {"name": "rest_unreg"}, token=rest_agent["token"])
            assert st == 200 and rest_unreg_res == {"revoked": True, "name": "rest_unreg", "state": "revoked"}, (st, rest_unreg_res)
            st, _, after_rev = h.admin_get("/api/state")
            rev_row = next(a for a in after_rev["agents"] if a["name"] == "temp_name")
            assert rev_row["state"] == "revoked" and rev_row["notify_email"] is None, rev_row
            tomb_inv = h.invite("receive")
            assert h.api_post("/pair/claim", {"id": tomb_inv["id"], "name": "temp_name", "description": "Blocked"}, token=tomb_inv["secret"])[0] == 409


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
    test_core_lifecycle_and_security()
    test_description_fuzz_and_rate_limit()
    print("ok (v2 api + admin workers)")
