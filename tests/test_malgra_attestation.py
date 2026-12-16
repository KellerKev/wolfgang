"""Per-request attestation signer (X-Malgra-Attestation): canonical-JSON/hash interop against
the shared vector (tests/data/attestation-vector.json, canonical copy in malgra/docs/), and
sign_attestation round-trips. The vector locks the cross-language contract with malgra's Rust
verifier and malgra-proxy's Rust signer — regenerate them together or not at all."""
import json
import time
from pathlib import Path

import jwt as pyjwt
import pytest

from wolfgang.plugins import malgra

VECTOR = json.loads((Path(__file__).parent / "data" / "attestation-vector.json").read_text(encoding="utf-8"))


def test_canonical_matches_vector():
    assert malgra.canonical_json(VECTOR["body"]) == VECTOR["canonical"]


def test_prompt_sha256_matches_vector():
    assert malgra.prompt_sha256(VECTOR["body"]) == VECTOR["prompt_sha256"]


def test_vector_jwt_verifies_with_vector_pubkey():
    decoded = pyjwt.decode(
        VECTOR["attestation_jwt"],
        VECTOR["rsa_public_key_pem"],
        algorithms=["RS256"],
        audience="malgra.test",
        options={"verify_exp": False},  # vector timestamps are fixed in the past by design
    )
    assert decoded == VECTOR["claims"]
    assert decoded["prompt_sha256"] == VECTOR["prompt_sha256"]


def test_sign_attestation_roundtrip(tmp_path):
    key_file = tmp_path / "vector_priv.pem"
    key_file.write_text(VECTOR["rsa_private_key_pem"])
    cm = {
        "jwt_sub": "vector-agent",
        "jwt_key_file": str(key_file),
        "endpoint": "https://malgra.test",
    }
    token = malgra.sign_attestation(cm, VECTOR["body"])
    assert token
    decoded = pyjwt.decode(
        token, VECTOR["rsa_public_key_pem"], algorithms=["RS256"], audience="malgra.test"
    )
    assert decoded["sub"] == "vector-agent"
    assert decoded["prompt_sha256"] == VECTOR["prompt_sha256"]
    assert decoded["checks"][0]["verdict"] == "allow"
    assert decoded["spans"] == [] and decoded["mcp"] == [] and decoded["env"] == {}
    now = int(time.time())
    assert now - 5 <= decoded["iat"] <= now + 5
    assert decoded["exp"] - decoded["iat"] == 120
    # Single-use: two attestations over the same body must differ (fresh jti).
    assert decoded["jti"] != pyjwt.decode(
        malgra.sign_attestation(cm, VECTOR["body"]),
        VECTOR["rsa_public_key_pem"], algorithms=["RS256"], audience="malgra.test",
    )["jti"]


def test_sign_attestation_custom_checks_and_no_key():
    assert malgra.sign_attestation({"endpoint": "https://x"}, {"a": 1}) == ""  # no key material
    cm = {"jwt_secret": "topsecret", "endpoint": "https://malgra.test", "jwt_sub": "w"}
    checks = [{"name": "content-guard", "version": "sim-0.1", "verdict": "flag", "score": 0.6}]
    token = malgra.sign_attestation(cm, {"a": 1}, checks=checks)
    decoded = pyjwt.decode(token, "topsecret", algorithms=["HS256"], audience="malgra.test")
    assert decoded["checks"] == checks
    assert decoded["prompt_sha256"] == malgra.prompt_sha256({"a": 1})


def test_canonical_unicode_not_escaped():
    # ensure_ascii=False is the contract: serde_json emits raw UTF-8, never \uXXXX for non-ASCII.
    assert malgra.canonical_json({"s": "Zürich 🚀"}) == '{"s":"Zürich 🚀"}'


def test_sign_attestation_sandbox_claim_roundtrip():
    cm = {"jwt_secret": "topsecret", "endpoint": "https://malgra.test", "jwt_sub": "wolfgang"}
    voucher = "sbx1.eyJmYWtlIjogImJvZHkifQ.deadbeef"  # forwarded verbatim, opaque to the signer
    sandbox = {
        "present": True,
        "profile": "dev-tight",
        "network_mode": "none",
        "config_hash": "abc123",
        "readonly": True,
        "marker_verified": True,
        "voucher": voucher,
    }
    token = malgra.sign_attestation(cm, {"a": 1}, sandbox=sandbox)
    decoded = pyjwt.decode(token, "topsecret", algorithms=["HS256"], audience="malgra.test")
    assert decoded["env"]["sandbox"] == sandbox
    # The voucher must pass through byte-identical — malgra re-verifies its signature.
    assert decoded["env"]["sandbox"]["voucher"] == voucher
    # No sandbox -> historical empty env claim (back-compat with the interop vector).
    plain = pyjwt.decode(malgra.sign_attestation(cm, {"a": 1}),
                         "topsecret", algorithms=["HS256"], audience="malgra.test")
    assert plain["env"] == {}


def test_launcher_voucher_python_verifier_mirrors_malgra(tmp_path, monkeypatch):
    # The sandbox launcher's mint + the Python mirror of malgra's Rust verifier agree.
    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))
    from wolfgang.sandbox import voucher as voucher_mod

    profile = {"name": "dev", "network": {"mode": "none", "egress_allow": [], "publish": []}}
    token = voucher_mod.mint_voucher(profile, agent="wolfgang", launcher_id="host-1")
    body = voucher_mod.verify_voucher(token, voucher_mod.public_key_hex())
    assert body["launcher"] == "host-1" and body["agent"] == "wolfgang" and body["v"] == 1
    # config_hash is the hash of the posture the voucher states (OAA specs/05 §1)
    posture = {k: body[k] for k in ("profile", "network_mode", "egress", "ingress", "readonly")}
    assert body["config_hash"] == malgra.prompt_sha256(posture)
    # Canonical-JSON discipline: the signed bytes decode to sorted-key compact JSON.
    import base64 as b64mod
    _, b64, _ = token.split(".")
    canon = b64mod.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4)).decode()
    assert canon == malgra.canonical_json(json.loads(canon))


def test_attestation_is_typed_and_the_bearer_is_not():
    """An attestation says what it is in its JWS header, so a gateway never takes it for the
    agent's bearer token although the same key signs both (OAA specs/04 §1, specs/07)."""
    cm = {"jwt_secret": "topsecret", "endpoint": "https://malgra.test", "jwt_sub": "wolfgang"}
    att = malgra.sign_attestation(cm, {"a": 1})
    assert pyjwt.get_unverified_header(att)["typ"] == "oaa-att+jwt"
    bearer = malgra.mint_jwt(cm)
    assert pyjwt.get_unverified_header(bearer).get("typ") in (None, "JWT")
    assert "prompt_sha256" not in pyjwt.decode(bearer, "topsecret", algorithms=["HS256"],
                                               options={"verify_aud": False})
