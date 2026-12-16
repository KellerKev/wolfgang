"""SMCP A2A §9 (results back to the sender) on wolfgang's side: the sender.

wolfgang forwards a task with a reply ticket and polls the worker for signed results. The
``result`` section of ``federation_conformance_vectors.json`` (the SMCP reference's) fixes the
reply tip, a proof carrying it, result messages, and the cases a sender must refuse or drop.
"""
import asyncio
import json
import time
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from wolfgang.plugins.smcp_native import SMCPClient, SMCPConfig
from wolfgang.plugins.smcp_native import _federation as fed

R = json.loads((Path(__file__).parent / "federation_conformance_vectors.json").read_text())["result"]
SECRET = R["hmac_secret"]


def test_result_vectors_reproduced():
    assert fed.reply_tip(R["reply"]) == R["reply_tip"]
    assert fed.canonical_proof(R["proof"]) == R["proof_canonical"]
    assert fed.hmac_sign_proof(SECRET, R["proof_canonical"]) == R["proof_signature"]
    for item in R["results"]:
        assert fed._canonical_json(item["signed"]["result"]) == item["canonical"]
        assert fed.sign_result(item["signed"]["result"], hmac_secret=SECRET) == item["signed"]


def test_sender_cases():
    def inbox():
        box = fed.ResultInbox(R["sender"], fed.ProofValidator(R["sender"], SECRET))
        box.issue(R["worker"], R["task_hash"], R["reply"], now=R["now"])
        return box

    by_seq = {i["signed"]["result"]["seq"]: i["signed"] for i in R["results"]}
    assert [m["seq"] for m in inbox().accept(list(by_seq.values()), now=R["now"])] == [1, 2]
    for case in R["cases"]:
        box = inbox()
        box.accept([by_seq[s] for s in case["accepted"]], now=R["now"])
        if case["expect"] == "drop":
            assert box.accept([case["signed"]], now=R["now"]) == [], case["why"]
        else:
            with pytest.raises(ValueError):
                box.accept([case["signed"]], now=R["now"])


def test_a_proof_carries_reply_tip_only_with_a_ticket():
    plain = fed.build_signed_proof("jwt", {"type": "x"}, "nodeB", "wolfgang", hmac_secret=SECRET)
    assert "reply_tip" not in plain["proof"]
    tip = fed.reply_tip(fed.new_reply("wolfgang"))
    with_tip = fed.build_signed_proof("jwt", {"type": "x"}, "nodeB", "wolfgang", hmac_secret=SECRET,
                                      reply_tip=tip)
    assert with_tip["proof"]["reply_tip"] == tip


def _client_and_worker(dispatch=None):
    """wolfgang's SMCPClient, its tool calls routed into a §9 worker (FederationReceiver)."""
    outbox = fed.ResultOutbox("nodeB", hmac_secret=SECRET)
    worker = fed.FederationReceiver("nodeB", SECRET, outbox=outbox, dispatch=dispatch)
    config = SMCPConfig()
    config.node_id = "wolfgang"
    client = SMCPClient(config)
    client._ws = object()                       # "connected"; the calls never reach a socket

    async def invoke_tool(tool_name, **params):
        if tool_name == "federated_key_exchange":
            return worker.key_exchange(params)
        if tool_name == "federated_forward":
            return worker.forward(params)
        if tool_name == "federated_result_poll":
            return await worker.result_poll_async(params)
        raise AssertionError(tool_name)

    client.invoke_tool = invoke_tool
    return client, outbox


def test_client_forwards_with_a_ticket_and_polls():
    holder = {}

    def dispatch(task, user, metadata):
        holder["ticket"] = metadata["reply_ticket"]
        metadata["reply_pending"] = True
        return {"status": "accepted"}

    client, outbox = _client_and_worker(dispatch)
    inbox = client.federation_inbox(hmac_secret=SECRET)

    async def run():
        ack = await client.federated_forward("nodeB", {"type": "job", "task_id": "t1"}, client_jwt="unused",
                                             hmac_secret=SECRET, inbox=inbox)
        ticket = ack["reply"]["ticket"]
        assert ticket == holder["ticket"] and ack["reply"]["accepted"] is True
        assert await client.federated_poll_results("nodeB", ticket, inbox) == []
        outbox.post(ticket, "running", note="working")
        asyncio.get_running_loop().call_later(0.2, lambda: outbox.post(ticket, "done", result={"n": 7}))
        got = await client.federated_poll_results("nodeB", ticket, inbox)
        got += await client.federated_poll_results("nodeB", ticket, inbox, wait=5)
        assert [(m["seq"], m["status"]) for m in got] == [(1, "running"), (2, "done")]
        assert got[1]["result"] == {"n": 7} and inbox.done(ticket)
        # the next poll acknowledges the final result, and the worker forgets the ticket
        assert await client.federated_poll_results("nodeB", ticket, inbox) == []
        with pytest.raises(ValueError):
            await client.federated_poll_results("nodeB", ticket, inbox)
    asyncio.run(run())


def test_results_from_a_pinned_peer_must_be_ps256():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    client, _ = _client_and_worker()
    inbox = client.federation_inbox(hmac_secret=SECRET, peer_keys={"nodeB": pub})
    reply = fed.new_reply("wolfgang")
    inbox.issue("nodeB", "h" * 64, reply)
    msg = fed.result_message(reply["ticket"], "h" * 64, "nodeB", "wolfgang", 1, "done")
    with pytest.raises(ValueError):
        inbox.accept([fed.sign_result(msg, hmac_secret=SECRET)], "nodeB")
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    assert inbox.accept([fed.sign_result(msg, private_key_pem=pem)], "nodeB")[0]["status"] == "done"


def test_an_inbox_without_a_federation_secret_takes_no_hs256():
    client, _ = _client_and_worker()
    inbox = client.federation_inbox()
    reply = fed.new_reply("wolfgang")
    inbox.issue("nodeB", "h" * 64, reply)
    msg = fed.result_message(reply["ticket"], "h" * 64, "nodeB", "wolfgang", 1, "done",
                             issued_at=time.time())
    with pytest.raises(ValueError):
        inbox.accept([fed.sign_result(msg, hmac_secret="")], "nodeB")


def test_a_worker_without_section_9_answers_without_reply():
    worker = fed.FederationReceiver("nodeB", SECRET)          # no outbox: §9 not implemented
    config = SMCPConfig()
    config.node_id = "wolfgang"
    client = SMCPClient(config)
    client._ws = object()

    async def invoke_tool(tool_name, **params):
        return worker.key_exchange(params) if tool_name == "federated_key_exchange" else worker.forward(params)
    client.invoke_tool = invoke_tool

    async def run():
        ack = await client.federated_forward("nodeB", {"type": "x"}, client_jwt="unused", hmac_secret=SECRET,
                                             inbox=client.federation_inbox(hmac_secret=SECRET))
        assert ack["status"] == "success" and "reply" not in ack
    asyncio.run(run())
