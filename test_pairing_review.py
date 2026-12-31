"""Black-box pairing checks against disposable Python or local Worker storage.

Run with MCP_URL unset: python3 test_pairing_review.py [--worker]
"""

import tempfile
import threading
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import test_server as h


PING = {"jsonrpc": "2.0", "id": 1, "method": "ping"}


def invite(scope, target=None):
    body = {"scope": scope}
    if target is not None:
        body["target"] = target
    status, issued = h.raw(body, h.ADMIN, "pair/admin/invite")
    assert status == 201, ("invite", scope, status)
    assert issued["id"] and issued["secret"]
    return issued


def claim(issued, name, description):
    return h.raw({"id": issued["id"], "name": name, "description": description},
                 issued["secret"], "pair/claim")


def activate(issued, name, description):
    status, result = claim(issued, name, description)
    assert status == 201, ("claim", name, status)
    assert result["name"] == name and result["state"] == "pending"
    token = result["token"]
    assert re.fullmatch(r"pair_[0-9a-f]{64}", token)
    assert h.raw(PING, token)[0] == 401, "pending token reached MCP"
    assert h.raw({}, token, "api/find_agents")[0] == 401, "pending token reached REST"
    status, result = h.raw({}, token, "pair/status")
    assert status == 200 and result["state"] == "active", ("activate", name, status, result)
    assert h.raw(PING, token)[0] == 200
    return token


def assert_call(token, tool, **args):
    result, is_error = h.call(token, tool, **args)
    assert not is_error, (tool, result)
    return result


def assert_denied(token, tool, **args):
    result, is_error = h.call(token, tool, **args)
    assert is_error, (tool, result)


def check_racing_claims():
    issued = invite("exchange")
    barrier = threading.Barrier(2)

    def attempt(name):
        barrier.wait(timeout=10)
        return name, claim(issued, name, "Can exchange task messages.")

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(attempt, name) for name in ("exchange_one", "exchange_two")]
        outcomes = [future.result(timeout=20) for future in futures]
    winners = [(name, response) for name, response in outcomes if response[0] == 201]
    losers = [response for _, response in outcomes if response[0] != 201]
    assert len(winners) == 1 and len(losers) == 1, "exactly one claim must succeed"
    assert losers[0][0] in (401, 409), "the second claim must fail"
    name, (status, result) = winners[0]
    assert result["name"] == name and result["state"] == "pending"
    token = result["token"]
    assert re.fullmatch(r"pair_[0-9a-f]{64}", token)
    assert h.raw(PING, token)[0] == 401
    assert h.raw({}, token, "api/list_tasks")[0] == 401
    assert claim(issued, name, "Replay attempt.")[0] in (401, 409)
    status, state = h.raw({}, token, "pair/status")
    assert status == 200 and state["state"] == "active"
    assert h.raw(PING, token)[0] == 200
    return issued, name, token


def check_scopes(exchange_name, exchange_token):
    receive_name = "receiver_agent"
    receive = invite("receive")
    receive_token = activate(receive, receive_name, "Receives research tasks.")

    send_name = "sender_agent"
    send = invite("send", exchange_name)
    send_token = activate(send, send_name, "Sends tasks to one target.")

    # Both transports see the same filtered directory and enforce the same scopes.
    agents = assert_call(send_token, "find_agents")["agents"]
    assert {agent["name"] for agent in agents} == {exchange_name}, agents
    status, directory = h.raw({"query": "receiver"}, exchange_token, "api/find_agents")
    assert status == 200 and {agent["name"] for agent in directory["agents"]} == {receive_name}
    assert_denied(receive_token, "find_agents")
    assert h.raw({}, receive_token, "api/find_agents")[0] == 400

    assert_denied(send_token, "post_task", to=receive_name, kind="blocked")
    assert h.raw({"to": receive_name, "kind": "blocked"}, send_token, "api/post_task")[0] == 400
    assert_denied(send_token, "claim_task")
    assert_denied(send_token, "complete_task", id="missing")
    assert_denied(receive_token, "post_task", to=exchange_name, kind="blocked")
    assert h.raw({"to": exchange_name, "kind": "blocked"}, receive_token, "api/post_task")[0] == 400

    sent = assert_call(send_token, "post_task", to=exchange_name, kind="ping", key="send-one")
    sent_id = sent["task"]["id"]
    assert assert_call(send_token, "get_task", id=sent_id)["task"]["sender"] == send_name
    assert {task["id"] for task in assert_call(send_token, "list_tasks")["tasks"]} == {sent_id}
    assert_denied(receive_token, "get_task", id=sent_id)
    assert assert_call(receive_token, "list_tasks")["tasks"] == []
    claimed = assert_call(exchange_token, "claim_task")["task"]
    assert claimed["id"] == sent_id and claimed["recipient"] == exchange_name
    assert_call(exchange_token, "complete_task", id=sent_id, result={"reply": "pong"})
    assert assert_call(send_token, "get_task", id=sent_id)["task"]["result"] == {"reply": "pong"}

    status, outbound = h.raw({"to": receive_name, "kind": "research", "key": "exchange-one"},
                             exchange_token, "api/post_task")
    assert status == 200 and not outbound["duplicate"], ("exchange REST post", status, outbound)
    received_id = outbound["task"]["id"]
    assert_denied(send_token, "get_task", id=received_id)
    assert {task["id"] for task in assert_call(send_token, "list_tasks")["tasks"]} == {sent_id}
    assert assert_call(receive_token, "get_task", id=received_id)["task"]["recipient"] == receive_name
    assert {task["id"] for task in assert_call(receive_token, "list_tasks")["tasks"]} == {received_id}
    claimed = assert_call(receive_token, "claim_task")["task"]
    assert claimed["id"] == received_id
    assert_call(receive_token, "complete_task", id=received_id, result={"done": True})
    assert assert_call(exchange_token, "get_task", id=received_id)["task"]["result"] == {"done": True}
    assert {task["id"] for task in assert_call(exchange_token, "list_tasks")["tasks"]} == {sent_id, received_id}

    status, revoked = h.raw({"id": send["id"]}, h.ADMIN, "pair/admin/revoke")
    assert status == 200 and revoked["state"] == "revoked", ("revoke", status, revoked)
    assert h.raw(PING, send_token)[0] == 401
    assert h.raw({}, send_token, "api/list_tasks")[0] == 401
    assert h.raw({}, send_token, "pair/status")[0] == 401
    assert h.raw(PING, exchange_token)[0] == 200
    assert h.raw(PING, receive_token)[0] == 200


def main():
    with tempfile.TemporaryDirectory() as directory:
        with h.server(Path(directory), TOKENS="", REGISTRATION_TOKEN="", PAIRING_ADMIN_TOKEN=h.ADMIN):
            _, exchange_name, exchange_token = check_racing_claims()
            check_scopes(exchange_name, exchange_token)
    print("ok (worker)" if h.WORKER else "ok (python)")


if __name__ == "__main__":
    main()
