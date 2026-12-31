"""Pairing edge cases in an isolated bridge. Never target a deployed service."""
import json
import os
import secrets
import sqlite3
import subprocess
import tempfile
import urllib.request
from pathlib import Path

import test_server as h
from test_pairing_review import invite, claim, activate, assert_call


def check(root):
    settings = {"PAIRING_ADMIN_TOKEN": h.ADMIN}
    with h.server(root, **settings):
        for other in (None, h.M, h.R):
            assert h.raw({"scope": "exchange"}, other, "pair/admin/invite")[0] == 401
        assert h.raw({}, h.ADMIN, "mcp")[0] == 401
        assert h.register("untrusted", h.ADMIN)[0] == 401
        assert h.raw({"scope": "send", "target": "absent"}, h.ADMIN, "pair/admin/invite")[0] == 409
        assert h.raw({}, h.ADMIN, "pair/join")[0] == 404
        issued = invite("exchange")
        for ident in [issued["id"], secrets.token_hex(16), issued["id"]]:
            with urllib.request.urlopen(h.URL[:-4] + "/p/" + ident) as response:
                assert response.headers["Cache-Control"] == "no-store"
                assert response.headers["Referrer-Policy"] == "no-referrer"
                assert response.read() == (h.HERE / "PAIRING.txt").read_bytes()
        for bad in ("", "x\nadmin", "x" * 201, issued["secret"], " "):
            assert claim(issued, "helper", bad)[0] == 400
        assert claim(issued, "research", "Static name")[0] == 409
        assert h.register("busy")[0] == 201
        assert claim(issued, "busy", "Already registered")[0] == 409
        member = activate(issued, "helper", "Finds classes on Instagram.")
        assert h.register("helper")[0] == 409
        assert h.raw({"query": "INSTAGRAM"}, h.M, "api/find_agents")[1] == {
            "agents": [{"name": "helper", "description": "Finds classes on Instagram."}]}
        assert h.raw({"scope": "receive"}, member, "pair/admin/invite")[0] == 401
        assert h.raw({}, member, "pair/admin/list")[0] == 401
        assert h.raw({"sender": "x"}, member, "api/post_task")[0] == 400
        assert h.raw({}, member, "api/constructor")[0] == 404
        assert h.raw({"name": "someone"}, member, "unregister")[0] == 403
        assert h.raw({"name": "helper"}, member, "unregister")[0] == 204
        assert h.raw({}, member, "pair/status")[0] == 401
        assert h.raw({}, h.M, "api/find_agents")[1]["agents"] == []
        assert h.register("helper")[0] == 409
        fresh = invite("exchange")
        assert claim(fresh, "helper", "Reusing revoked name")[0] == 409
        lost = claim(fresh, "lost", "Dropped response")[1]["token"]
        assert h.raw({}, h.M, "api/find_agents")[1]["agents"] == []
        members = h.raw({}, h.ADMIN, "pair/admin/list")[1]["members"]
        assert len(members) == 1 and "hash" not in json.dumps(members) and lost not in json.dumps(members)
        cancelled = invite("exchange")
        assert h.raw({"id": cancelled["id"]}, h.ADMIN, "pair/admin/revoke")[0] == 200
        assert claim(cancelled, "cancelled", "Cancelled")[0] == 401
        expired = invite("exchange")
        for _ in range(18):
            invite("receive")
        assert h.raw({"scope": "receive"}, h.ADMIN, "pair/admin/invite")[0] == 409

    sql = "UPDATE pairings SET expires_at=unixepoch()-10 WHERE state IN ('invited','pending');"
    if h.WORKER:
        subprocess.run([h.HERE/"node_modules/.bin/cf", "d1", "raw", "DB", "--local", "--sql", sql],
                       check=True, cwd=root, stdout=subprocess.DEVNULL,
                       env={k: v for k, v in os.environ.items() if k != "BRIDGE_D1_ID"})
    else:
        with sqlite3.connect(root/"test.db") as conn:
            conn.execute(sql)
    with h.server(root, **settings):
        assert h.raw({}, lost, "pair/status")[0] == 401
        assert claim(expired, "late", "Expired")[0] == 401
        replacement = activate(invite("receive"), "lost", "Recovered")
        assert h.raw({}, lost, "pair/status")[0] == 401
        assert assert_call(replacement, "list_tasks")["tasks"] == []


if __name__ == "__main__":
    if h.URL:
        raise SystemExit("Unset MCP_URL before running this local suite.")
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory))
    print("invitation lifecycle ok")
