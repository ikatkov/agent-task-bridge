"""End-to-end black-box tests for Progressive Trust v3 (4-step ladder, UUID-keyed familiarity, TrustGate DO)."""
import json
import tempfile
import time
from pathlib import Path

from test_bridge import OWNER_EMAIL, http_req


def start_trust_stack(
    root,
    *,
    test_wait_seconds="2",
    promote_after="2",
    familiarity_examples="2",
    accept_most_promote_after="2",
    accept_most_min_span_seconds="0",
):
    """Start API + Admin Workers with fast TrustGate test timings."""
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
        (root / ".dev.vars").write_text(
            f"UI_OWNER={OWNER_EMAIL}\n"
            f"LEASE_SECONDS=5\n"
            f"MAX_ATTEMPTS=2\n"
            f"TRUST_TEST_WAIT_SECONDS={test_wait_seconds}\n"
            f"TRUST_PROMOTE_AFTER={promote_after}\n"
            f"TRUST_FAMILIARITY_EXAMPLES={familiarity_examples}\n"
            f"TRUST_ACCEPT_MOST_PROMOTE_AFTER={accept_most_promote_after}\n"
            f"TRUST_ACCEPT_MOST_MIN_SPAN_SECONDS={accept_most_min_span_seconds}\n"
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

    return _cm()


def run_tests():
    with tempfile.TemporaryDirectory() as td:
        with start_trust_stack(
            Path(td),
            test_wait_seconds="2",
            promote_after="2",
            familiarity_examples="2",
            accept_most_promote_after="2",
            accept_most_min_span_seconds="0",
        ) as (h, _):
            # Verify Admin UI serves the 4-step trust picker, Review sub-tabs, and side panel cleanly.
            code, hdrs, html = h.admin_get("/")
            assert code == 200
            for marker in ('id="tab-review"', 'id="invite-trust-picker"', 'id="rtab-queued"', 'id="side-panel"'):
                assert marker in html, marker
            assert "require-trusted-types-for 'script'" in hdrs.get("Content-Security-Policy", "")

            # 1. Mint two equal peer agents with aliases.
            peer1 = h.mint("peer-alpha", "Primary peer agent", scope="exchange", alias="peer-alpha")
            peer1_id, peer1_tok = peer1["id"], peer1["token"]

            peer2 = h.mint("peer-beta", "Second peer agent", scope="exchange", alias="peer-beta")
            peer2_id, peer2_tok = peer2["id"], peer2["token"]

            # 2. Invite an agent starting at Step 1: Always ask (5 min default wait window).
            inv = h.invite("exchange", alias="untrusted_muse", trust_level="always_ask", trust_window_seconds=300)
            ext_id, ext_tok, ext_act = h.claim_and_activate(
                inv,
                "untrusted_muse",
                "Supervised peer connected through TrustGate",
            )
            assert ext_act["alias"] == "untrusted_muse"

            # Universal peer discovery: untrusted_muse sees both peer-alpha and peer-beta equally.
            ext_dir, err = h.mcp_call(ext_tok, "find_agents")
            assert not err and {"peer-alpha", "peer-beta"}.issubset({a["alias"] for a in ext_dir["agents"]}), ext_dir

            # 3. Step 1 (Always ask): post task #1 -> held, invisible to peer-alpha; exact digest approves.
            p1, err = h.mcp_call(
                ext_tok,
                "post_task",
                to="peer-alpha",
                kind="research",
                key="res-1",
                thread_id="t-trust",
                payload={"text": "Summarize Q4 metrics"},
            )
            assert not err and not p1["duplicate"], p1
            act1_id = p1["task"]["id"]
            assert act1_id.startswith("act_") and p1["task"]["status"] == "review"
            assert p1["task"]["supervision_rung"] == "always_ask"

            # Retrying with the same key returns duplicate=True and creates no second held action.
            p1_dup, err = h.mcp_call(
                ext_tok,
                "post_task",
                to="peer-alpha",
                kind="research",
                key="res-1",
                payload={"text": "Tampered payload on retry"},
            )
            assert not err and p1_dup["duplicate"] is True and p1_dup["task"]["id"] == act1_id, p1_dup

            # Recipient MUST NOT see the held task anywhere.
            assert h.mcp_call(peer1_tok, "claim_task")[0]["task"] is None
            assert h.mcp_call(peer1_tok, "list_tasks")[0]["tasks"] == []
            assert h.mcp_call(peer1_tok, "get_task", id=act1_id)[1] is True

            # Sender sees its own held task via get_task & list_tasks.
            assert h.mcp_call(ext_tok, "get_task", id=act1_id)[0]["task"]["status"] == "review"
            listed_rev, err = h.mcp_call(ext_tok, "list_tasks", status="review")
            assert not err and [t["id"] for t in listed_rev["tasks"]] == [act1_id], listed_rev

            st, _, rev = h.admin_get("/api/review")
            assert st == 200 and len(rev["held_actions"]) == 1, rev
            digest1 = rev["held_actions"][0]["spec"]["digest"]

            # Wrong digest fails closed (409); exact digest approves & delivers to peer-alpha.
            assert h.admin_post("/api/review/approve", {"id": act1_id, "expected_digest": "0" * 64})[0] == 409
            st, _, app1 = h.admin_post("/api/review/approve", {"id": act1_id, "expected_digest": digest1})
            assert st == 200 and app1["action"]["status"] == "completed", (st, app1)

            c1 = h.mcp_call(peer1_tok, "claim_task")[0]["task"]
            assert c1 is not None and c1["payload"] == {"text": "Summarize Q4 metrics"}
            assert h.mcp_call(peer1_tok, "complete_task", id=c1["id"], attempt=1, result={"reply": "Q4 summary"})[1] is False

            # "Should have asked me" is refused (422) on a human-approved message!
            assert h.admin_post("/api/review/should-have-asked", {"id": act1_id})[0] == 422

            # Caller cancel_task on a held action cancels WITHOUT resetting clean progress!
            p_canc = h.mcp_call(ext_tok, "post_task", to="peer-alpha", kind="research", key="res-cancel", payload={"text": "nvm"})[0]["task"]
            assert h.mcp_call(ext_tok, "cancel_task", id=p_canc["id"])[0]["task"]["status"] == "cancelled"

            # Second human-approved clean completion unlocks suggestion for Wait, then act!
            p2 = h.mcp_call(ext_tok, "post_task", to="peer-alpha", kind="research", key="res-2", payload={"text": "Summarize Q1"})[0]["task"]
            rev = h.admin_get("/api/review")[2]
            digest2 = next(a["spec"]["digest"] for a in rev["held_actions"] if a["id"] == p2["id"])
            assert h.admin_post("/api/review/approve", {"id": p2["id"], "expected_digest": digest2})[0] == 200
            c2 = h.mcp_call(peer1_tok, "claim_task")[0]["task"]
            assert h.mcp_call(peer1_tok, "complete_task", id=c2["id"], attempt=1, result={"reply": "Q1 summary"})[1] is False

            st, _, tview = h.admin_get(f"/api/trust?agent_id={ext_id}")
            assert st == 200 and tview["mode"] == "always_ask", (st, tview)
            assert tview["suggestion"]["mode"] == "wait_then_act", tview

            # 4. Step 2 (Wait, then act): move up with 12-hour window (43200s); check optimistic revision!
            assert h.admin_post(
                "/api/trust/set-level",
                {
                    "agent_id": ext_id,
                    "trust_level": "wait_then_act",
                    "trust_window_seconds": 43200,
                    "expected_revision": 999,
                },
            )[0] == 409

            st, _, moved_wait = h.admin_post(
                "/api/trust/set-level",
                {
                    "agent_id": ext_id,
                    "trust_level": "wait_then_act",
                    "trust_window_seconds": 43200,
                    "expected_revision": tview["revision"],
                    "source": "suggestion",
                },
            )
            assert st == 200 and moved_wait["mode"] == "wait_then_act" and moved_wait["window_seconds"] == 43200, (st, moved_wait)
            assert moved_wait["suggestion"] is None

            # Task #3 queued -> Release now (exact digest) delivers immediately & counts as wait_then_act!
            q1 = h.mcp_call(ext_tok, "post_task", to="peer-beta", kind="digest", key="q-1", payload={"text": "Digest 1"})[0]["task"]
            assert q1["status"] == "review" and q1["supervision_rung"] == "wait_then_act", q1
            rev = h.admin_get("/api/review")[2]
            q1_digest = next(a["spec"]["digest"] for a in rev["held_actions"] if a["id"] == q1["id"])
            assert h.admin_post("/api/review/release", {"id": q1["id"], "expected_digest": "0" * 64})[0] == 409
            st, _, rel1 = h.admin_post("/api/review/release", {"id": q1["id"], "expected_digest": q1_digest})
            assert st == 200 and rel1["action"]["approvalSource"] == "wait_then_act" and rel1["action"]["releasedBy"] == OWNER_EMAIL, (st, rel1)
            cq1 = h.mcp_call(peer2_tok, "claim_task")[0]["task"]
            assert cq1 is not None and h.mcp_call(peer2_tok, "complete_task", id=cq1["id"], attempt=1, result={"reply": "d1"})[1] is False

            # Task #4 queued -> Stop cancels before delivery, restarts record, keeps mode wait_then_act!
            q_stop = h.mcp_call(ext_tok, "post_task", to="peer-beta", kind="digest", key="q-stop", payload={"text": "Stop me"})[0]["task"]
            st, _, stopped = h.admin_post("/api/review/stop", {"id": q_stop["id"], "reason": "not needed"})
            assert st == 200 and stopped["action"]["status"] == "vetoed", (st, stopped)
            assert h.mcp_call(ext_tok, "get_task", id=q_stop["id"])[0]["task"]["status"] == "rejected"
            time.sleep(2.2)
            assert h.mcp_call(peer2_tok, "claim_task")[0]["task"] is None
            tview = h.admin_get(f"/api/trust?agent_id={ext_id}")[2]
            assert tview["mode"] == "wait_then_act" and tview["suggestion"] is None, tview

            # Two unstopped timer-released wait_then_act runs earn suggestion for Accept most!
            wait_completed_ids = []
            for idx in ("w1", "w2"):
                qw = h.mcp_call(ext_tok, "post_task", to="peer-beta", kind="digest", key=idx, payload={"text": idx})[0]["task"]
                assert qw["supervision_rung"] == "wait_then_act"
                wait_completed_ids.append(qw["id"])
                time.sleep(2.3)
                cw = h.mcp_call(peer2_tok, "claim_task")[0]["task"]
                assert cw is not None and cw["payload"] == {"text": idx}
                assert h.mcp_call(peer2_tok, "complete_task", id=cw["id"], attempt=1, result={"reply": "ok"})[1] is False

            tview = h.admin_get(f"/api/trust?agent_id={ext_id}")[2]
            assert tview["suggestion"]["mode"] == "accept_most", tview

            # 5. Step 3 (Accept most): familiar (peer1_id:research & peer2_id:digest) auto-deliver;
            #    unfamiliar (peer1_id:deploy & peer2_id:research) MUST STILL ASK!
            st, _, moved_acc = h.admin_post(
                "/api/trust/set-level",
                {
                    "agent_id": ext_id,
                    "trust_level": "accept_most",
                    "expected_revision": tview["revision"],
                    "source": "suggestion",
                },
            )
            assert st == 200 and moved_acc["mode"] == "accept_most" and moved_acc["window_seconds"] == 43200, (st, moved_acc)

            unfam_deploy = h.mcp_call(ext_tok, "post_task", to="peer-alpha", kind="deploy", key="dep-1", payload={"text": "Deploy prod"})[0]["task"]
            assert unfam_deploy["status"] == "review" and unfam_deploy["supervision_rung"] == "always_ask"
            assert unfam_deploy["decision_basis"]["reason"] == "unfamiliar", unfam_deploy

            unfam_peer = h.mcp_call(ext_tok, "post_task", to="peer-beta", kind="research", key="beta-res", payload={"text": "Research on beta"})[0]["task"]
            assert unfam_peer["status"] == "review" and unfam_peer["supervision_rung"] == "always_ask"

            # Familiar (peer-alpha:research) auto-delivers immediately (2 clean human-approved completions)!
            for idx in ("fam-1", "fam-2"):
                pf = h.mcp_call(ext_tok, "post_task", to="peer-alpha", kind="research", key=idx, payload={"text": f"Familiar {idx}"})[0]["task"]
                assert pf["status"] == "pending", pf
                cf = h.mcp_call(peer1_tok, "claim_task")[0]["task"]
                assert cf is not None and cf["id"] == pf["id"]
                assert h.mcp_call(peer1_tok, "complete_task", id=cf["id"], attempt=1, result={"reply": "fam ok"})[1] is False

            # v3 SECURITY REGRESSION #1 (UUID-keyed familiarity):
            # Revoke peer-alpha (#1) and enroll a brand-new peer-alpha (#2) with the SAME alias.
            # Posting kind="research" to "peer-alpha" MUST ask as 'unfamiliar' — zero inherited familiarity!
            assert h.admin_post("/api/revoke", {"id": peer1_id})[0] == 200
            peer1_v2 = h.mint("peer-alpha v2", "Brand new peer-alpha", scope="exchange", alias="peer-alpha")
            assert peer1_v2["id"] != peer1_id
            rebound_res = h.mcp_call(
                ext_tok,
                "post_task",
                to="peer-alpha",
                kind="research",
                key="res-rebound",
                payload={"text": "Must NOT auto-deliver to replacement UUID"},
            )[0]["task"]
            assert rebound_res["status"] == "review" and rebound_res["decision_basis"]["reason"] == "unfamiliar", rebound_res
            assert h.mcp_call(peer1_v2["token"], "claim_task")[0]["task"] is None

            # Admin /api/messages surfaces trust_approved_by='accept_most' & can_say_should_have_asked=True!
            st, _, msgs = h.admin_get("/api/messages?limit=20")
            assert st == 200
            fam_msg = next(m for m in msgs["tasks"] if m["key"] == "fam-1")
            assert fam_msg["trust_approved_by"] == "accept_most"
            assert fam_msg["trust"]["can_say_should_have_asked"] is True, fam_msg
            fam_action_id = fam_msg["trust_action_id"]

            # 2 accept_most completions earn suggestion for Autonomous (span=0 in test)!
            tview = h.admin_get(f"/api/trust?agent_id={ext_id}")[2]
            assert tview["suggestion"]["mode"] == "autonomous", tview

            # 6. Step 4 (Autonomous): even unfamiliar (peer-alpha v2:deploy) delivers without asking!
            st, _, moved_auto = h.admin_post(
                "/api/trust/set-level",
                {
                    "agent_id": ext_id,
                    "trust_level": "autonomous",
                    "expected_revision": tview["revision"],
                    "source": "suggestion",
                },
            )
            assert st == 200 and moved_auto["mode"] == "autonomous", (st, moved_auto)

            auto_dep = h.mcp_call(ext_tok, "post_task", to="peer-alpha", kind="deploy", key="dep-auto", payload={"text": "Auto deploy"})[0]["task"]
            assert auto_dep["status"] == "pending", auto_dep
            c_dep = h.mcp_call(peer1_v2["token"], "claim_task")[0]["task"]
            assert c_dep is not None and h.mcp_call(peer1_v2["token"], "complete_task", id=c_dep["id"], attempt=1, result={"reply": "deployed"})[1] is False

            msgs = h.admin_get("/api/messages?limit=20")[2]
            dep_msg = next(m for m in msgs["tasks"] if m["key"] == "dep-auto")
            assert dep_msg["trust_approved_by"] == "autonomous"
            auto_action_id = dep_msg["trust_action_id"]

            # 7. "Should have asked me" moves down ONE rung below its approver & is idempotent!
            st, _, sha1 = h.admin_post("/api/review/should-have-asked", {"id": auto_action_id})
            assert st == 200 and sha1["moved_to"] == "accept_most" and sha1["already_recorded"] is False, (st, sha1)
            st, _, sha1_dup = h.admin_post("/api/review/should-have-asked", {"id": auto_action_id})
            assert st == 200 and sha1_dup["already_recorded"] is True
            assert h.admin_get(f"/api/trust?agent_id={ext_id}")[2]["mode"] == "accept_most"

            st, _, sha2 = h.admin_post("/api/review/should-have-asked", {"id": fam_action_id})
            assert st == 200 and sha2["moved_to"] == "wait_then_act", (st, sha2)
            tview = h.admin_get(f"/api/trust?agent_id={ext_id}")[2]
            assert tview["mode"] == "wait_then_act" and tview["window_seconds"] == 43200, tview

            # v3 SECURITY REGRESSION #2 (UUID-pinned execution during wait_then_act window):
            # Queue a task for peer1_v2 ("peer-alpha"), revoke peer1_v2 inside the window,
            # and mint peer1_v3 ("peer-alpha"). After the timer elapses, peer1_v3 MUST get NOTHING!
            q_hijack = h.mcp_call(
                ext_tok,
                "post_task",
                to="peer-alpha",
                kind="secret",
                key="q-hijack",
                payload={"text": "Only for peer1_v2"},
            )[0]["task"]
            assert q_hijack["supervision_rung"] == "wait_then_act"
            assert h.admin_post("/api/revoke", {"id": peer1_v2["id"]})[0] == 200
            peer1_v3 = h.mint("peer-alpha v3", "Successor inside wait window", scope="exchange", alias="peer-alpha")
            time.sleep(2.3)
            assert h.mcp_call(peer1_v3["token"], "claim_task")[0]["task"] is None
            assert h.mcp_call(ext_tok, "get_task", id=q_hijack["id"])[0]["task"]["status"] == "cancelled"

            # Queue one message on wait_then_act, then click "Should have asked me" on an earlier wait_then_act
            # completion -> moves Wait, then act -> Always ask AND pulls the queued message back to Always ask!
            q_pullback = h.mcp_call(ext_tok, "post_task", to="peer-beta", kind="digest", key="q-pull", payload={"text": "Pull me back"})[0]["task"]
            assert q_pullback["supervision_rung"] == "wait_then_act"
            st, _, sha3 = h.admin_post("/api/review/should-have-asked", {"id": wait_completed_ids[0]})
            assert st == 200 and sha3["moved_to"] == "always_ask", (st, sha3)
            assert h.admin_get(f"/api/trust?agent_id={ext_id}")[2]["mode"] == "always_ask"
            time.sleep(2.3)
            assert h.mcp_call(peer2_tok, "claim_task")[0]["task"] is None
            assert h.mcp_call(ext_tok, "get_task", id=q_pullback["id"])[0]["task"]["supervision_rung"] == "always_ask"

            # Switching back to accept_most asks on peer-beta:digest with reason='corrected'!
            tview = h.admin_get(f"/api/trust?agent_id={ext_id}")[2]
            assert h.admin_post(
                "/api/trust/set-level",
                {"agent_id": ext_id, "trust_level": "accept_most", "expected_revision": tview["revision"]},
            )[0] == 200
            after_corr_beta = h.mcp_call(ext_tok, "post_task", to="peer-beta", kind="digest", key="dig-corr", payload={"text": "Should also ask"})[0]["task"]
            assert after_corr_beta["status"] == "review" and after_corr_beta["decision_basis"]["reason"] == "corrected", after_corr_beta

            # 8. Recipient failure (complete_task status='failed') on an auto-delivered task demotes to always_ask!
            tview = h.admin_get(f"/api/trust?agent_id={ext_id}")[2]
            assert h.admin_post(
                "/api/trust/set-level",
                {"agent_id": ext_id, "trust_level": "autonomous", "expected_revision": tview["revision"]},
            )[0] == 200
            p_fail = h.mcp_call(ext_tok, "post_task", to="peer-beta", kind="digest", key="dig-fail", payload={"text": "Fail at recipient"})[0]["task"]
            assert p_fail["status"] == "pending", p_fail
            cfail = h.mcp_call(peer2_tok, "claim_task")[0]["task"]
            assert cfail is not None and h.mcp_call(peer2_tok, "complete_task", id=cfail["id"], attempt=1, status="failed", result={"error": "refused"})[1] is False
            assert h.admin_get(f"/api/trust?agent_id={ext_id}")[2]["mode"] == "always_ask"

            # 9. v3 SECURITY REGRESSION #3 (Revocation tombstoning):
            # Revoking agent cancels all remaining held actions AND tombstones its TrustGate envelope (state='blocked')!
            assert h.admin_post("/api/revoke", {"id": ext_id})[0] == 200
            rev = h.admin_get("/api/review")[2]
            assert rev["held_actions"] == [], rev
            ext_env = next(e for e in rev["envelopes"] if e["actor"] == ext_id)
            assert ext_env["state"] == "blocked", ext_env

            # 10. Audit log records every trust/review lifecycle event with zero secrets.
            st, _, aud = h.admin_get("/api/audit?limit=100")
            assert st == 200
            aud_json = json.dumps(aud)
            for secret_val in (ext_tok, peer1_tok, peer2_tok):
                assert secret_val not in aud_json
            events = {e["event"] for e in aud["events"]}
            for expected in (
                "task.approved",
                "task.released_now",
                "task.auto_released",
                "task.stopped",
                "trust.level_changed",
                "trust.should_have_asked",
                "trust.demoted",
            ):
                assert expected in events, (expected, events)


if __name__ == "__main__":
    run_tests()
    print("ok (v3 progressive trust + UUID-keyed familiarity + alias-rebind safety + tombstoning)")
