"""Adversarial black-box checks for the local Agent Task Bridge v2 Workers and D1.

The D1 CLI is used only to seed expired-time fixtures and inspect final invariants.
Requests under test go through the two HTTP Workers. Run: python3 test_security_v2.py
"""

import json
import http.client
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from test_bridge import CF_BIN, OWNER_EMAIL, http_req, start_stack


DB_ID = "00000000-0000-4000-8000-000000000001"
PING = {"jsonrpc": "2.0", "id": 1, "method": "ping"}


def d1(root, sql):
    """Run fixture SQL against the same local D1 backing the Workers."""
    env = dict(os.environ, BRIDGE_D1_ID=DB_ID, WRANGLER_SEND_METRICS="false")
    proc = subprocess.run(
        [CF_BIN, "d1", "raw", DB_ID, "--local", "--sql=" + sql],
        cwd=root,
        env=env,
        text=True,
        capture_output=True,
        timeout=30,
    )
    assert proc.returncode == 0, (sql, proc.stderr[-1000:])
    result = json.loads(proc.stdout)[0]
    assert result["success"], (sql, result)
    cols = result["results"]["columns"]
    return [dict(zip(cols, row)) for row in result["results"]["rows"]]


def raw_request(url, method, data, headers):
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


def register_local(h, name):
    status, _, data = h.api_post(
        "/register", {"name": name, "description": "Local security test"}, token=h.reg_token
    )
    assert status == 201, (status, data)
    return data


def wait_for(predicate, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    assert predicate(), "timed out waiting for scheduled maintenance"


def post_revoke_race(role):
    with tempfile.TemporaryDirectory() as td:
        with start_stack(Path(td)) as (h, _):
            sender = h.mint(f"race_sender_{role}", "Race sender")
            recipient = h.mint(f"race_recipient_{role}", "Race recipient")
            doomed = sender if role == "sender" else recipient
            body = json.dumps({"to": recipient["name"], "kind": "race", "key": role}).encode()
            port = int(h.api_base.rsplit(":", 1)[1])
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                # Send headers and pause the body. The Worker authenticates before it
                # reads JSON, letting revocation land between auth and the SQL insert.
                conn.putrequest("POST", "/api/post_task")
                conn.putheader("Authorization", "Bearer " + sender["token"])
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", str(len(body)))
                conn.endheaders()
                time.sleep(0.5)
                assert h.admin_post("/api/revoke", {"id": doomed["id"]})[0] == 200
                conn.send(body)
                response = conn.getresponse()
                code = response.status
                response.read()
            finally:
                conn.close()
            assert code in (200, 400, 401, 429), (role, code)
            open_rows = d1(
                td,
                "SELECT COUNT(*) AS n FROM tasks WHERE "
                + ("sender_id" if role == "sender" else "recipient_id")
                + f" = '{doomed['id']}' AND status IN ('pending','claimed')",
            )
            assert open_rows[0]["n"] == 0, (role, code, open_rows)


def test_post_revoke_sender_race():
    post_revoke_race("sender")


def test_post_revoke_recipient_race():
    post_revoke_race("recipient")


def test_expired_mint_and_scheduled_maintenance():
    with tempfile.TemporaryDirectory() as td:
        with start_stack(Path(td), lease_seconds="1") as (h, _):
            expired = h.mint("ttl_expired", "Expires for security test", ttl_days=1)
            sender = h.mint("cron_sender", "Cron fixture sender")
            recipient = h.mint("cron_recipient", "Cron fixture recipient")
            local = register_local(h, "cron_local")
            invite = h.invite("exchange")
            pending_invite = h.invite("exchange")
            status, _, pending = h.api_post(
                "/pair/claim",
                {"id": pending_invite["id"], "name": "cron_pending", "description": "Pending fixture"},
                token=pending_invite["secret"],
            )
            assert status == 201, (status, pending)
            posted, err = h.mcp_call(
                sender["token"], "post_task", to=recipient["name"], kind="cron", max_attempts=1
            )
            assert not err, posted
            task_id = posted["task"]["id"]
            claimed, err = h.mcp_call(recipient["token"], "claim_task")
            assert not err and claimed["task"]["id"] == task_id

            d1(
                td,
                f"UPDATE agents SET expires_at = unixepoch()-1 WHERE id = '{expired['id']}';"
                f"UPDATE invites SET expires_at = unixepoch()-1 WHERE id = '{invite['id']}';"
                f"UPDATE agents SET expires_at = unixepoch()-1 WHERE id = '{pending['id']}';"
                f"UPDATE tasks SET lease_until = unixepoch()-1 WHERE id = '{task_id}';"
                f"UPDATE agents SET last_seen_at = unixepoch()-15*86400 WHERE id = '{local['id']}';",
            )
            assert h.api_post("/mcp", PING, token=expired["token"])[0] == 401
            assert h.api_post("/api/list_tasks", {}, token=expired["token"])[0] == 401

            code, _, _ = http_req(h.api_base + "/cdn-cgi/local/scheduled")
            assert code == 200, code

            def swept():
                return d1(
                    td,
                    "SELECT "
                    f"(SELECT COUNT(*) FROM invites WHERE id='{invite['id']}') AS invite_left,"
                    f"(SELECT COUNT(*) FROM agents WHERE id='{pending['id']}') AS pending_left,"
                    f"(SELECT status FROM tasks WHERE id='{task_id}') AS task_status,"
                    f"(SELECT state FROM agents WHERE id='{local['id']}') AS local_state",
                ) == [{"invite_left": 0, "pending_left": 0, "task_status": "failed", "local_state": "revoked"}]

            wait_for(swept)
            assert h.api_post("/pair/status", {}, token=pending["token"])[0] == 401
            assert h.api_post("/mcp", PING, token=local["token"])[0] == 401
            assert h.mcp_call(sender["token"], "get_task", id=task_id)[0]["task"]["status"] == "failed"


def test_revoked_send_target_blocks_claim():
    with tempfile.TemporaryDirectory() as td:
        with start_stack(Path(td)) as (h, _):
            target = h.mint("target_to_revoke", "Receive tasks", scope="receive")
            invite = h.invite("send", target_agent_id=target["id"])
            assert h.admin_post("/api/revoke", {"id": target["id"]})[0] == 200
            code, _, _ = h.api_post(
                "/pair/claim",
                {"id": invite["id"], "name": "orphaned_sender", "description": "Should never enroll"},
                token=invite["secret"],
            )
            assert code in (401, 409), code
            assert d1(td, f"SELECT COUNT(*) AS n FROM agents WHERE name='orphaned_sender'")[0]["n"] == 0


def test_ipv6_64_pair_limit():
    with tempfile.TemporaryDirectory() as td:
        with start_stack(Path(td)) as (h, _):
            body = {"id": secrets.token_hex(16), "name": "unknown", "description": "Test"}
            token = "invite_" + secrets.token_hex(32)
            ip_a = "2001:db8:abcd:12::1"
            ip_b = "2001:0db8:abcd:0012::2"
            codes = [
                h.api_post("/pair/claim", body, token=token, extra_headers={"CF-Connecting-IP": ip_a})[0]
                for _ in range(12)
            ] + [
                h.api_post("/pair/claim", body, token=token, extra_headers={"CF-Connecting-IP": ip_b})[0]
                for _ in range(12)
            ]
            assert codes[:12] == [401] * 12, codes
            assert 429 in codes[12:], codes


def test_invalid_requests_do_not_consume_agent_quota():
    with tempfile.TemporaryDirectory() as td:
        with start_stack(Path(td)) as (h, _):
            agent = h.mint("quota_agent", "Quota test")
            for _ in range(80):
                assert h.api_post("/mcp", PING, token="pair_bad")[0] == 401
                assert h.api_post("/api/does_not_exist", {}, token=agent["token"])[0] == 404
            for i in range(55):
                code, _, data = h.api_post("/mcp", PING, token=agent["token"])
                assert code == 200, (i, code, data)


def test_admin_access_csrf_xss_and_methods():
    payload = '<img src=x onerror=alert("bridge-xss")>'
    with tempfile.TemporaryDirectory() as td:
        with start_stack(Path(td), access_email="attacker@example.com") as (h, _):
            forged = {"Cf-Access-Authenticated-User-Email": OWNER_EMAIL}
            assert h.admin_get("/api/state", forged)[0] == 403
            assert h.admin_post("/api/mint", {"name": "bad", "description": "Bad", "scope": "exchange"}, forged)[0] == 403
    with tempfile.TemporaryDirectory() as td:
        with start_stack(Path(td), access_email="") as (h, _):
            assert h.admin_get("/", {"Cf-Access-Authenticated-User-Email": OWNER_EMAIL})[0] == 403
    with tempfile.TemporaryDirectory() as td:
        with start_stack(Path(td)) as (h, _):
            minted = h.mint("xss_agent", payload)
            code, headers, html = h.admin_get("/")
            assert code == 200 and payload not in html
            csp = headers.get("Content-Security-Policy", "")
            for directive in ("default-src 'self'", "base-uri 'none'", "object-src 'none'", "frame-ancestors 'none'"):
                assert directive in csp, csp
            assert headers.get("Cache-Control") == "private, no-store"
            assert headers.get("Referrer-Policy") == "no-referrer"
            assert headers.get("Cross-Origin-Resource-Policy") == "same-origin"
            code, _, state = h.admin_get("/api/state")
            assert code == 200 and any(a["id"] == minted["id"] and a["description"] == payload for a in state["agents"])
            code, _, js = h.admin_get("/app.js")
            assert code == 200 and "innerHTML" not in js and "outerHTML" not in js
            assert "textContent" in js and "insertAdjacentHTML" not in js
            for extra in (
                {"Origin": "https://evil.example"},
                {"Content-Type": "text/plain"},
                {"Sec-Fetch-Site": "cross-site"},
                {"Sec-Fetch-Site": "same-site"},
            ):
                assert h.admin_post("/api/invite", {"scope": "exchange"}, extra)[0] == 403
            for method in ("PUT", "DELETE"):
                assert http_req(h.admin_base + "/api/revoke", method)[0] == 405
            bad_json = raw_request(
                h.admin_base + "/api/invite",
                "POST",
                b'{"scope":',
                {"Origin": h.admin_base, "Content-Type": "application/json", "Sec-Fetch-Site": "same-origin"},
            )
            assert bad_json[0] == 400, bad_json
            assert h.admin_get("/api/not-a-route")[0] == 404
            assert h.api_post("/admin/invite", {"scope": "exchange"})[0] == 404


def test_pending_target_revocation_cannot_activate():
    """A send-only pending member must not activate after its pinned target is revoked."""
    with tempfile.TemporaryDirectory() as td:
        with start_stack(Path(td)) as (h, _):
            target = h.mint("pending_target", "Receive tasks", scope="receive")
            invite = h.invite("send", target_agent_id=target["id"])
            code, _, pending = h.api_post(
                "/pair/claim",
                {"id": invite["id"], "name": "pending_sender", "description": "Pinned sender"},
                token=invite["secret"],
            )
            assert code == 201, (code, pending)
            assert h.admin_post("/api/revoke", {"id": target["id"]})[0] == 200
            code, _, _ = h.api_post("/pair/status", {}, token=pending["token"])
            assert code in (401, 409), code


def test_expired_recipient_ttl_releases_queued_tasks():
    """Once a minted recipient expires, its inaccessible inbox must not lock sender quotas."""
    with tempfile.TemporaryDirectory() as td:
        with start_stack(Path(td)) as (h, _):
            sender = h.mint("ttl_sender", "TTL sender")
            recipient = h.mint("ttl_recipient", "TTL recipient", ttl_days=1)
            posted, err = h.mcp_call(sender["token"], "post_task", to=recipient["name"], kind="ttl")
            assert not err, posted
            task_id = posted["task"]["id"]
            d1(td, f"UPDATE agents SET expires_at=unixepoch()-1 WHERE id='{recipient['id']}'")
            assert h.api_post("/mcp", PING, token=recipient["token"])[0] == 401
            assert http_req(h.api_base + "/cdn-cgi/local/scheduled")[0] == 200
            wait_for(lambda: d1(td, f"SELECT status FROM tasks WHERE id='{task_id}'")[0]["status"] != "pending")
            task, err = h.mcp_call(sender["token"], "get_task", id=task_id)
            assert not err and task["task"]["status"] == "failed", task


TESTS = [
    test_post_revoke_sender_race,
    test_post_revoke_recipient_race,
    test_expired_mint_and_scheduled_maintenance,
    test_revoked_send_target_blocks_claim,
    test_ipv6_64_pair_limit,
    test_invalid_requests_do_not_consume_agent_quota,
    test_admin_access_csrf_xss_and_methods,
    test_pending_target_revocation_cannot_activate,
    test_expired_recipient_ttl_releases_queued_tasks,
]


if __name__ == "__main__":
    failures = 0
    for test in TESTS:
        try:
            test()
            print("PASS", test.__name__, flush=True)
        except Exception as exc:
            failures += 1
            print("FAIL", test.__name__, repr(exc), flush=True)
    print(f"security v2: {len(TESTS) - failures} passed, {failures} failed", flush=True)
    sys.exit(1 if failures else 0)
