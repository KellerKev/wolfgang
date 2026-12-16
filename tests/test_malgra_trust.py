"""malgra verifiable-trust client: ed25519 instance-key server-auth +
signed governance-receipt verification. Fully offline."""
import base64
import json

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wolfgang.plugins import malgra as m


def _instance_key():
    sk = Ed25519PrivateKey.generate()
    raw = sk.public_key().public_bytes(serialization.Encoding.Raw,
                                       serialization.PublicFormat.Raw)
    return sk, raw.hex()


# --- server-authenticated channel ----------------------------------

def test_server_identity_config_pin_ok():
    sk, pub_hex = _instance_key()
    pem = b"-----BEGIN PUBLIC KEY-----\nFAKE-RSA\n-----END PUBLIC KEY-----\n"
    sig = sk.sign(pem).hex()
    pinned, spk = m._verify_server_identity(pem, "host", sig, pub_hex, pub_hex)
    assert pinned is True and spk == pub_hex


def test_server_identity_pin_mismatch_raises():
    sk, pub_hex = _instance_key()
    _, other_hex = _instance_key()
    pem = b"PEM"
    with pytest.raises(Exception):
        m._verify_server_identity(pem, "host", sk.sign(pem).hex(), pub_hex, other_hex)


def test_server_identity_bad_signature_raises():
    sk, pub_hex = _instance_key()
    # Signature over different bytes than the presented PEM → must fail closed.
    with pytest.raises(Exception):
        m._verify_server_identity(b"PEM", "host", sk.sign(b"OTHER").hex(), pub_hex, pub_hex)


def test_server_identity_tofu_then_key_change(tmp_path, monkeypatch):
    monkeypatch.setattr(m, "_keystore_path", lambda: tmp_path / "malgra_keys.json")
    sk, pub_hex = _instance_key()
    pem = b"PEM"
    pinned, _ = m._verify_server_identity(pem, "h", sk.sign(pem).hex(), pub_hex, None)
    assert pinned is False                      # trust-on-first-use
    # same key, again → fine
    m._verify_server_identity(pem, "h", sk.sign(pem).hex(), pub_hex, None)
    # a DIFFERENT instance key for the same host → rejected (key swap)
    sk2, pub2 = _instance_key()
    with pytest.raises(Exception):
        m._verify_server_identity(b"P2", "h", sk2.sign(b"P2").hex(), pub2, None)


# --- signed governance receipts -------------------------------------

def _make_receipt(sk, facts):
    canon = json.dumps(facts, sort_keys=True, separators=(",", ":")).encode()
    b64 = base64.urlsafe_b64encode(canon).decode().rstrip("=")
    return f"v1.{b64}.{sk.sign(canon).hex()}"


def test_verify_receipt_ok():
    sk, pub_hex = _instance_key()
    facts = {"route": "local", "policy": "allow", "pii": "redactions=2", "ledger_seq": 7}
    out = m.verify_receipt(_make_receipt(sk, facts), pub_hex)
    assert out == facts and out["route"] == "local"


def test_verify_receipt_tampered_body_fails():
    sk, pub_hex = _instance_key()
    receipt = _make_receipt(sk, {"route": "local"})
    ver, _b64, sig = receipt.split(".")
    forged_body = base64.urlsafe_b64encode(b'{"route":"frontier"}').decode().rstrip("=")
    assert m.verify_receipt(f"{ver}.{forged_body}.{sig}", pub_hex) is None


def test_verify_receipt_wrong_key_fails():
    sk, _ = _instance_key()
    _, other_hex = _instance_key()
    assert m.verify_receipt(_make_receipt(sk, {"route": "local"}), other_hex) is None


def test_verify_receipt_empty_inputs():
    assert m.verify_receipt("", "deadbeef") is None
    assert m.verify_receipt("v1.x.y", "") is None


# --- OAA round 2: statements, receipts ------------------------------------

def test_an_unverified_statement_does_not_keep_private_turns(monkeypatch):
    rule = {"honoured": True, "from": "confidential", "kept_on": ["guard"], "otherwise": "refuse"}
    monkeypatch.setattr(m, "governance_statement", lambda cm: {"private_turns": rule, "_verified": False})
    assert m.keeps_private_turns({}) is False
    monkeypatch.setattr(m, "governance_statement", lambda cm: {"private_turns": rule, "_verified": True})
    assert m.keeps_private_turns({}) is True
    hosted = dict(rule, kept_on=["guard_hosted"])
    monkeypatch.setattr(m, "governance_statement", lambda cm: {"private_turns": hosted, "_verified": True})
    assert m.keeps_private_turns({}) is False


def test_a_receipt_needs_route_and_policy_and_its_own_request():
    import hashlib
    sk, pub_hex = _instance_key()
    assert m.verify_receipt(_make_receipt(sk, {"route": "local"}), pub_hex) is None, "no policy: not a receipt"
    req = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    h = hashlib.sha256(m.canonical_json(req).encode()).hexdigest()
    facts = {"route": "frontier", "policy": "allow", "request_sha256": h}
    assert m.verify_receipt(_make_receipt(sk, facts), pub_hex, req) == facts
    other = dict(req, model="n")
    assert m.verify_receipt(_make_receipt(sk, facts), pub_hex, other) is None, "bound to another request"
