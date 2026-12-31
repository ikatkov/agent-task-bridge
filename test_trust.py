"""End-to-end black-box tests for Progressive Trust (TrustGate Durable Object + Review Queue)."""
import json
import secrets
import tempfile
import time
from pathlib import Path

from test_bridge import OWNER_EMAIL, http_req, start_stack


def test_progressive_trust_end_to_end():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        with start_stack(root, lease_seconds="5") as (h, _):
            # Override TrustGate test timings in .dev.vars? start_stack already started workers;
            # let's pass TRUST_WAIT_SECONDS & TRUST_PROMOTE_AFTER via a custom .dev.vars helper below.
            pass


def start_trust_stack(root, *, wait_seconds="2", promote_after="2"):
    """Start API + Admin Workers with short TrustGate wait window & promotion threshold."""
    from contextlib import contextmanager
    import http.client
    import os
    import subprocess
    import sys
    import urllib.error
    from test_bridge import BridgeHarness, CF_BIN, HERE, free_port, stage_project

    @contextmanager
    def _cm():
        stage_project(root)
        persist = root / ".state"
        reg = secrets.token_hex(32)
        (root / ".dev.vars").write_text(
            f"REGISTRATION_TOKEN={reg}\n"
            f"UI_OWNER={OWNER_EMAIL}\n"
            f"LEASE_SECONDS=5\n"
            f"MAX_ATTEMPTS=2\n"
            f"TRUST_WAIT_SECONDS={wait_seconds}\n"
            f"TRUST_PROMOTE_AFTER={promote_after}\n"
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

        admin_env = dict(base_env, BRIDGE_LOCAL_ACCESS_EMAIL=OWNER_EMAIL)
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
                    assert api_proc.poll() is None, "api worker exited"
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
                    assert admin_proc.poll() is None, "admin worker exited"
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

    return _cm()


def run_tests():
    with tempfile.TemporaryDirectory() as td:
        with start_trust_stack(Path(td), wait_seconds="2", promote_after="2") as (h, _):
            # Verify Admin UI serves Review Queue markup cleanly.
            code, hdrs, html = h.admin_get("/")
            assert code == 200 and 'id="tab-review"' in html and 'id="invite-trust"' in html
            assert "require-trusted-types-for 'script'" in hdrs.get("Content-Security-Policy", "")

            # 1. Register trusted local swarm session.
            st, _, swarm = h.api_post(
                "/register",
                {"name": "codex-swarm", "description": "Trusted local swarm coordinator"},
                token=h.reg_token,
            )
            assert st == 201, (st, swarm)
            swarm_tok = swarm["token"]

            # 2. Invite an untrusted external agent with Progressive Trust (Ask First -> Wait Then Act)
            #    and opt-in local swarm ingress, plus a second external agent WITHOUT local ingress.
            st, _, inv_data = h.admin_post(
                "/api/invite",
                {
                    "scope": "exchange",
                    "target_agent_id": None,
                    "trust_mode": "ask_first",
                    "ceiling_rung": "wait_then_act",
                    "allow_local_ingress": True,
                },
            )
            assert st == 201 and inv_data["trust_mode"] == "ask_first" and inv_data["ceiling_rung"] == "wait_then_act", (st, inv_data)
            inv_id, inv_secret = inv_data["link"].split("/p/")[1].split("#")
            ext_id, ext_tok = h.claim_and_activate(
                {"id": inv_id, "secret": inv_secret},
                "untrusted_muse",
                "External assistant hooked into swarm via review queue",
            )

            no_local = h.mint("ext_isolated", "No local swarm access", scope="exchange")
            no_local_tok = no_local["token"]

            # Untrusted agent WITH allow_local_ingress discovers codex-swarm; isolated agent does NOT.
            ext_dir, err = h.mcp_call(ext_tok, "find_agents")
            assert not err and "codex-swarm" in {a["name"] for a in ext_dir["agents"]}, ext_dir
            iso_dir, err = h.mcp_call(no_local_tok, "find_agents")
            assert not err and "codex-swarm" not in {a["name"] for a in iso_dir["agents"]}, iso_dir
            blk, is_err = h.mcp_call(no_local_tok, "post_task", to="codex-swarm", kind="inject")
            assert is_err and blk["code"] == "recipient_unavailable", blk

            # 3. Untrusted agent posts task #1 (research) -> held in Review Queue, invisible to codex-swarm!
            p1, err = h.mcp_call(
                ext_tok,
                "post_task",
                to="codex-swarm",
                kind="research",
                key="res-1",
                thread_id="t-trust",
                payload={"text": "Summarize Q4 metrics"},
            )
            assert not err and not p1["duplicate"], p1
            act1_id = p1["task"]["id"]
            assert act1_id.startswith("act_") and p1["task"]["status"] == "review", p1
            assert p1["task"]["supervision_rung"] == "ask_first"

            # Retrying with the same key returns duplicate=True and creates no second held action.
            p1_dup, err = h.mcp_call(
                ext_tok,
                "post_task",
                to="codex-swarm",
                kind="research",
                key="res-1",
                payload={"text": "Tampered payload on retry"},
            )
            assert not err and p1_dup["duplicate"] is True and p1_dup["task"]["id"] == act1_id, p1_dup

            # Recipient MUST NOT see the held task anywhere (claim_task, list_tasks, or get_task)!
            assert h.mcp_call(swarm_tok, "claim_task")[0]["task"] is None
            assert h.mcp_call(swarm_tok, "list_tasks")[0]["tasks"] == []
            assert h.mcp_call(swarm_tok, "get_task", id=act1_id)[1] is True

            # Sender CAN see its own held task via get_task & list_tasks.
            got_held, err = h.mcp_call(ext_tok, "get_task", id=act1_id)
            assert not err and got_held["task"]["status"] == "review", got_held
            listed_rev, err = h.mcp_call(ext_tok, "list_tasks", status="review")
            assert not err and [t["id"] for t in listed_rev["tasks"]] == [act1_id], listed_rev

            # Admin state reflects 1 held review item; /api/review exposes digest & local_swarm zone.
            st, _, state = h.admin_get("/api/state")
            assert st == 200 and state["review_counts"] == {"held": 1, "promotions_ready": 0}, state
            st, _, rev = h.admin_get("/api/review")
            assert st == 200 and len(rev["held_actions"]) == 1, rev
            a1 = rev["held_actions"][0]
            assert a1["id"] == act1_id and a1["spec"]["facts"]["targetZone"] == "local_swarm"
            digest1 = a1["spec"]["digest"]

            # 4. Wrong digest fails closed (409); exact digest approves & delivers to codex-swarm!
            assert h.admin_post("/api/review/approve", {"id": act1_id, "expected_digest": "0" * 64})[0] == 409
            st, _, app1 = h.admin_post("/api/review/approve", {"id": act1_id, "expected_digest": digest1})
            assert st == 200 and app1["action"]["status"] == "completed", (st, app1)

            # Sender polling the SAME act_ ID seamlessly sees the live D1 task status!
            got_live, err = h.mcp_call(ext_tok, "get_task", id=act1_id)
            assert not err and got_live["task"]["status"] == "pending", got_live

            # codex-swarm claims & completes #1 -> deferred verifier increments cleanStreak to 1!
            c1 = h.mcp_call(swarm_tok, "claim_task")[0]["task"]
            assert c1 is not None and c1["kind"] == "research" and c1["payload"] == {"text": "Summarize Q4 metrics"}
            d1_res, err = h.mcp_call(swarm_tok, "complete_task", id=c1["id"], attempt=1, result={"reply": "Q4 summary"})
            assert not err and d1_res["task"]["status"] == "done"

            # Sender polling act1_id now sees the completed reply!
            got_done, err = h.mcp_call(ext_tok, "get_task", id=act1_id)
            assert not err and got_done["task"]["status"] == "done" and got_done["task"]["result"] == {"reply": "Q4 summary"}

            st, _, rev = h.admin_get("/api/review")
            env_res = next(e for e in rev["envelopes"] if e["scopeKey"] == "local_swarm:research")
            assert env_res["cleanStreak"] == 1 and env_res["promotionCandidate"] is None, env_res

            # 5. Caller cancel_task on a held action cancels WITHOUT demoting cleanStreak!
            p_canc, err = h.mcp_call(ext_tok, "post_task", to="codex-swarm", kind="research", key="res-cancel", payload={"text": "nvm"})
            assert not err and p_canc["task"]["status"] == "review"
            canc_res, err = h.mcp_call(ext_tok, "cancel_task", id=p_canc["task"]["id"])
            assert not err and canc_res["task"]["status"] == "cancelled", canc_res
            st, _, rev = h.admin_get("/api/review")
            env_res = next(e for e in rev["envelopes"] if e["scopeKey"] == "local_swarm:research")
            assert env_res["cleanStreak"] == 1, env_res

            # 6. Second clean approved + completed task unlocks promotionCandidate -> human clicks Graduate!
            p2, err = h.mcp_call(ext_tok, "post_task", to="codex-swarm", kind="research", key="res-2", payload={"text": "Summarize Q1"})
            act2_id = p2["task"]["id"]
            st, _, rev = h.admin_get("/api/review")
            digest2 = next(a["spec"]["digest"] for a in rev["held_actions"] if a["id"] == act2_id)
            assert h.admin_post("/api/review/approve", {"id": act2_id, "expected_digest": digest2})[0] == 200
            c2 = h.mcp_call(swarm_tok, "claim_task")[0]["task"]
            assert h.mcp_call(swarm_tok, "complete_task", id=c2["id"], attempt=1, result={"reply": "Q1 summary"})[1] is False

            st, _, state = h.admin_get("/api/state")
            assert state["review_counts"]["promotions_ready"] == 1, state
            st, _, rev = h.admin_get("/api/review")
            env_res = next(e for e in rev["envelopes"] if e["scopeKey"] == "local_swarm:research")
            assert env_res["currentRung"] == "ask_first"
            assert env_res["promotionCandidate"]["nextRung"] == "wait_then_act"

            st, _, grad = h.admin_post("/api/trust/graduate", {"envelope_id": env_res["id"]})
            assert st == 200 and grad["envelope"]["currentRung"] == "wait_then_act", (st, grad)

            # 7. Research now enters wait_then_act and auto-releases after 2s; deploy stays in ask_first!
            p3, err = h.mcp_call(ext_tok, "post_task", to="codex-swarm", kind="research", key="res-3", payload={"text": "Auto-release test"})
            assert not err and p3["task"]["status"] == "review" and p3["task"]["supervision_rung"] == "wait_then_act", p3

            p_dep, err = h.mcp_call(ext_tok, "post_task", to="codex-swarm", kind="deploy", key="dep-1", payload={"text": "Deploy prod"})
            assert not err and p_dep["task"]["status"] == "review" and p_dep["task"]["supervision_rung"] == "ask_first", p_dep

            # Immediately before 2s window elapses, codex-swarm still claims nothing.
            assert h.mcp_call(swarm_tok, "claim_task")[0]["task"] is None
            time.sleep(2.3)

            # After 2s wait window, research auto-releases and codex-swarm claims it; deploy remains held!
            c3 = h.mcp_call(swarm_tok, "claim_task")[0]["task"]
            assert c3 is not None and c3["kind"] == "research" and c3["payload"] == {"text": "Auto-release test"}, c3
            assert h.mcp_call(swarm_tok, "complete_task", id=c3["id"], attempt=1, result={"reply": "Auto ok"})[1] is False
            assert h.mcp_call(swarm_tok, "claim_task")[0]["task"] is None

            # 7b. Recipient failure (complete_task status='failed') on wait_then_act immediately demotes!
            p3b, err = h.mcp_call(ext_tok, "post_task", to="codex-swarm", kind="research", key="res-3b", payload={"text": "Will fail at recipient"})
            assert not err and p3b["task"]["supervision_rung"] == "wait_then_act"
            time.sleep(2.3)
            c3b = h.mcp_call(swarm_tok, "claim_task")[0]["task"]
            assert c3b is not None and c3b["payload"] == {"text": "Will fail at recipient"}
            assert h.mcp_call(swarm_tok, "complete_task", id=c3b["id"], attempt=1, status="failed", result={"error": "refused_prompt_injection"})[1] is False
            # Envelope must have snapped back to ask_first immediately!
            p3c, err = h.mcp_call(ext_tok, "post_task", to="codex-swarm", kind="research", key="res-3c", payload={"text": "After recipient failure"})
            assert not err and p3c["task"]["supervision_rung"] == "ask_first", p3c
            assert h.mcp_call(ext_tok, "cancel_task", id=p3c["task"]["id"])[1] is False

            # Re-graduate research via 2 clean runs to test veto & ceiling tightening.
            for idx in ("re1", "re2"):
                pr = h.mcp_call(ext_tok, "post_task", to="codex-swarm", kind="research", key=idx, payload={"text": idx})[0]["task"]
                rev = h.admin_get("/api/review")[2]
                dg = next(a["spec"]["digest"] for a in rev["held_actions"] if a["id"] == pr["id"])
                assert h.admin_post("/api/review/approve", {"id": pr["id"], "expected_digest": dg})[0] == 200
                cr = h.mcp_call(swarm_tok, "claim_task")[0]["task"]
                assert h.mcp_call(swarm_tok, "complete_task", id=cr["id"], attempt=1, result={"reply": "ok"})[1] is False
            assert h.admin_post("/api/trust/graduate", {"envelope_id": env_res["id"]})[0] == 200

            # 8. Veto a wait_then_act research message -> rejected + envelope snaps back to ask_first!
            p4, err = h.mcp_call(ext_tok, "post_task", to="codex-swarm", kind="research", key="res-4", payload={"text": "Suspicious prompt"})
            assert not err and p4["task"]["supervision_rung"] == "wait_then_act"
            st, _, vet = h.admin_post("/api/review/veto", {"id": p4["task"]["id"], "reason": "prompt injection"})
            assert st == 200 and vet["action"]["status"] == "vetoed", (st, vet)
            got_vet = h.mcp_call(ext_tok, "get_task", id=p4["task"]["id"])[0]["task"]
            assert got_vet["status"] == "rejected"
            time.sleep(2.2)
            assert h.mcp_call(swarm_tok, "claim_task")[0]["task"] is None

            # Next research task is back in ask_first!
            p5, err = h.mcp_call(ext_tok, "post_task", to="codex-swarm", kind="research", key="res-5", payload={"text": "Back to ask_first"})
            assert not err and p5["task"]["supervision_rung"] == "ask_first", p5

            # 9. Block deploy envelope -> cancels held deploy task and denies future deploy tasks!
            st, _, rev = h.admin_get("/api/review")
            env_dep = next(e for e in rev["envelopes"] if e["scopeKey"] == "local_swarm:deploy")
            st, _, blk_env = h.admin_post("/api/trust/block", {"envelope_id": env_dep["id"], "blocked": True})
            assert st == 200 and blk_env["envelope"]["state"] == "blocked", (st, blk_env)
            assert h.mcp_call(ext_tok, "get_task", id=p_dep["task"]["id"])[0]["task"]["status"] == "cancelled"
            dep_denied, is_err = h.mcp_call(ext_tok, "post_task", to="codex-swarm", kind="deploy", key="dep-2", payload={"text": "Blocked"})
            assert is_err and dep_denied["code"] == "operation_not_permitted", dep_denied

            # Unblock deploy -> allowed back into ask_first!
            st, _, unblk = h.admin_post("/api/trust/block", {"envelope_id": env_dep["id"], "blocked": False})
            assert st == 200 and unblk["envelope"]["state"] == "active"
            dep_ok, is_err = h.mcp_call(ext_tok, "post_task", to="codex-swarm", kind="deploy", key="dep-3", payload={"text": "Needs review"})
            assert not is_err and dep_ok["task"]["status"] == "review" and dep_ok["task"]["supervision_rung"] == "ask_first"

            # 10. Revoking untrusted agent cancels its remaining held actions in TrustGate!
            assert h.admin_post("/api/revoke", {"id": ext_id})[0] == 200
            st, _, rev = h.admin_get("/api/review")
            assert rev["held_actions"] == [], rev

            # 11. Audit log records every trust/review lifecycle event with zero secrets.
            st, _, aud = h.admin_get("/api/audit?limit=100")
            assert st == 200
            aud_json = json.dumps(aud)
            for secret_val in (ext_tok, swarm_tok, no_local_tok, h.reg_token):
                assert secret_val not in aud_json
            events = {e["event"] for e in aud["events"]}
            for expected in ("task.approved", "task.auto_released", "task.vetoed", "trust.graduated", "trust.demoted", "trust.blocked", "trust.unblocked"):
                assert expected in events, (expected, events)


if __name__ == "__main__":
    run_tests()
    print("ok (progressive trust review queue + TrustGate DO)")
