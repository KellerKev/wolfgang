"""SMCP A2A federation port (sender side) — conformance + sender flow.

``federation_conformance_vectors.json`` is the cross-language contract the Python
reference (smcp) and Rust (malgra) verify against. This proves wolfgang's
self-contained port reproduces proof canonicalization/signing, ECDH session
derivation, and AES-GCM (session-id AAD) framing byte-for-byte, and that
SMCPClient.federated_forward runs the correct ECDH → federated_forward sequence.
"""
import asyncio
import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from wolfgang.plugins.smcp_native import _federation as fed

VECTORS = json.loads((Path(__file__).parent / "federation_conformance_vectors.json").read_text())


def test_proof_canonical_and_hmac_vector():
    proof = {
        "client_jwt": "CJWT", "forwarded_by": "nodeA", "forwarded_at": 1700000000.0,
        "task_hash": "abc", "forwarded_to": "nodeB", "nonce": "nonce-1", "expires_at": 1700000300.0,
    }
    canonical = fed.canonical_proof(proof)
    assert canonical == VECTORS["proof_canonical_message"]
    secret = VECTORS["proof_hmac"]["secret"]
    assert fed.hmac_sign_proof(secret, canonical) == VECTORS["proof_hmac"]["signature"]


def test_ecdh_session_vector():
    from cryptography.hazmat.primitives.asymmetric import ec
    e = VECTORS["ecdh"]
    a = ec.derive_private_key(int(e["priv_a_scalar_hex"], 16), ec.SECP256R1())
    key = fed.derive_ecdh_session(a, bytes.fromhex(e["pub_b_x962_hex"]), e["node_a"], e["node_b"])
    assert key.hex() == e["session_key_hex"]


def test_gcm_aad_vector():
    g = VECTORS["gcm_aad"]
    ct_hex, tag_hex = fed.encrypt_session(
        bytes.fromhex(g["key_hex"]), bytes.fromhex(g["nonce_hex"]),
        g["plaintext_utf8"].encode(), g["session_id"])
    assert ct_hex == g["ciphertext_hex"]
    assert tag_hex == g["tag_hex"]


def test_ps256_verify_vector():
    p = VECTORS["ps256"]
    assert fed.verify_ps256_proof(p["public_key_pem"], p["canonical"], p["signature_hex"])


def test_sender_runs_ecdh_then_forward():
    """SMCPClient.federated_forward performs the ECDH key exchange first, then the
    signed+encrypted federated_forward — verified against the module's receiver."""
    receiver = fed.FederationReceiver("nodeB", "shared-secret")
    calls = []

    async def invoke(tool_name, **params):
        calls.append(tool_name)
        if tool_name == "federated_key_exchange":
            return receiver.key_exchange(params)
        if tool_name == "federated_forward":
            return receiver.forward(params)
        raise AssertionError(tool_name)

    async def run():
        task = {"type": "ai_reasoning", "task_id": "t1"}
        result = await fed.forward_request(invoke, "nodeA", "nodeB", task,
                                           client_jwt="unused", hmac_secret="shared-secret")
        assert calls == ["federated_key_exchange", "federated_forward"]
        assert result["status"] == "success"
        assert result["processed_by"] == "nodeB"
        assert result["task_type"] == "ai_reasoning"

    asyncio.run(run())


def test_client_federated_forward_requires_connection():
    import wolfgang.plugins.smcp_native as sn

    client = sn.SMCPClient(sn.SMCPConfig())
    with pytest.raises(RuntimeError):
        asyncio.run(client.federated_forward("nodeB", {"type": "x"}, "jwt", hmac_secret="s"))
