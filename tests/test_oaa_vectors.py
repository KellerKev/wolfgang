"""Wolfgang's own code against the Open Agent Attestation vectors (copies in tests/data/oaa, CC0).

The agent side of OAA: canonical JSON (specs/00), request attestations (04), sandbox vouchers and
proofs (05), SMCP v3 (08), and the checks an agent can make of its gateway through
wolfgang/plugins/malgra/audit.py: receipts (03), the ledger (01), posture attestations (02) and the audit of
a ledger against kept receipts (03 §4). The audit delegates to OAA's reference verifier; every
ledger, retention and receipt-audit vector is run against that verifier in test_oaa_verifier.py.
"""
import json
from pathlib import Path

import pytest

from wolfgang.core import jcs
from wolfgang.plugins import malgra
from wolfgang.plugins.malgra import audit

VEC = Path(__file__).parent / "data" / "oaa"
LEDGER = json.loads((VEC / "ledger" / "expected.json").read_text())
AUDIT = json.loads((VEC / "receipt-audit.json").read_text())
KEY = LEDGER["instance_pubkey"]


def test_canonical_json_matches_rfc_8785_examples():
    c = chr
    numbers = {1.0: "1", 0.7: "0.7", 1e-05: "0.00001", 1e-07: "1e-7", 1e21: "1e+21", 4.5: "4.5",
               0.002: "0.002", 1e-27: "1e-27", 333333333.33333329: "333333333.3333333", -0.0: "0"}
    for x, want in numbers.items():
        assert jcs.es_number(x) == want
    keys = {c(0x20ac): 1, c(13): 2, c(0xfb33): 3, "1": 4, c(0x1f600): 5, c(0x80): 6, c(0xf6): 7}
    assert list(json.loads(jcs.canonical(keys)).values()) == [2, 4, 6, 7, 1, 5, 3]
    # An integer a double cannot hold exactly is written as the nearest double, as RFC 8785 does
    # (the gateway computes the same after parsing the number).
    assert jcs.canonical([2 ** 53 - 1, 2 ** 53 + 1, -(2 ** 53) - 1, 2 ** 64 - 1]) == \
        "[9007199254740991,9007199254740992,-9007199254740992,18446744073709552000]"
    for bad in (float("nan"), 10 ** 400, {1: "x"}):
        with pytest.raises(jcs.CanonicalError):
            jcs.canonical(bad)


def test_request_attestation_vector():
    v = json.loads((Path(__file__).parent / "data" / "attestation-vector.json").read_text())
    assert malgra.canonical_json(v["body"]) == v["canonical"]
    assert malgra.prompt_sha256(v["body"]) == v["prompt_sha256"]


@pytest.mark.parametrize("case,expect", LEDGER["cases"].items())
def test_ledger_vectors(case, expect):
    lines = (VEC / "ledger" / case.split(" ")[0]).read_text().splitlines()
    r = audit.verify_ledger(lines, KEY, allow_gaps=expect["mode"] == "slice")
    assert r.ok is expect["ok"], r.error
    if expect["ok"]:
        assert r.entries == expect["entries"]
        if "head_hash" in expect:
            assert (r.head_seq, r.head_hash) == (expect["head_seq"], expect["head_hash"])
    else:
        assert f"seq {expect['error_at_seq']}" in r.error


def test_ledger_with_a_duplicate_key_is_refused():
    lines = (VEC / "ledger" / "valid.jsonl").read_text().splitlines()
    lines[3] = '{"decision":"allowed",' + lines[3][1:]
    assert not audit.verify_ledger(lines, KEY).ok


def test_receipt_vector():
    v = json.loads((VEC / "receipt.json").read_text())
    assert malgra.verify_receipt(v["receipt"], v["instance_pubkey"]) == v["body"]


def test_not_scanned_receipt_vector():
    """OAA specs/03 §1: a body nothing could read (audio) has a receipt that says `not_scanned`."""
    v = json.loads((VEC / "receipt.json").read_text())
    ns = v["not_scanned"]
    facts = malgra.verify_receipt(ns["receipt"], v["instance_pubkey"])
    assert facts == ns["body"] and facts["pii"] == "not_scanned"


def test_late_record_is_outside_the_receipts():
    """OAA specs/03 §1: a record written after the response left carries `late=1` and the request's
    `req`; the receipts pinned the head before it and still match."""
    lines = (VEC / "ledger" / "late-record.jsonl").read_text().splitlines()
    late = json.loads(lines[-1])
    assert "late=1" in late["detail"].split() and late["req"] == json.loads(lines[2])["req"]
    r = audit.audit_receipts(lines, AUDIT["receipts"], AUDIT["instance_pubkey"])
    assert r.ok and r.checked == 3


def test_posture_attestation_vector():
    doc = json.loads((VEC / "posture-attestation.json").read_text())["document"]
    assert audit.verify_posture(doc, doc["pubkey"])["instance_id"] == "gw-test-1"
    with pytest.raises(audit.AuditError):
        audit.verify_posture(doc, "00" * 32)
    with pytest.raises(audit.AuditError):
        audit.verify_posture(doc, "")                      # no pinned key: proves nothing
    forged = dict(doc, attestation=dict(doc["attestation"], version="9.9.9"))
    with pytest.raises(audit.AuditError):
        audit.verify_posture(forged, doc["pubkey"])


@pytest.mark.parametrize("case,expect", AUDIT["cases"].items())
def test_receipt_audit_vectors(case, expect):
    lines = (VEC / case).read_text().splitlines()
    r = audit.audit_receipts(lines, AUDIT["receipts"], AUDIT["instance_pubkey"],
                             allow_gaps=expect["mode"] == "slice")
    assert r.ok is expect["ok"], r.problems
    if expect.get("ledger_fails"):
        return
    assert r.checked == expect["checked"] and r.not_checkable == expect.get("not_checkable", 0)
    assert sorted(int(p.split(":")[0].split()[1]) for p in r.problems) == expect.get("problem_receipts", [])


def test_sandbox_voucher_vectors():
    from wolfgang.sandbox import voucher
    for name in ("sandbox-voucher.json", "sandbox-voucher-bound.json"):
        v = json.loads((VEC / name).read_text())
        assert voucher.verify_voucher(v["voucher"], v["launcher_pubkey"], now=v["verify_at"]) == v["body"]


def test_smcp_v3_vector():
    from wolfgang.plugins import smcp_native as s
    v = json.loads((VEC / "smcp-v3.json").read_text())
    _fernet, mac = s._derive_keys(v["secret_key"], v["kdf_salt"])
    assert mac.hex() == v["mac_key_hex"]


def test_kept_receipts_round_trip(tmp_path):
    p = tmp_path / "receipts.jsonl"
    for r in AUDIT["receipts"]:
        audit.record_receipt(r, "gw.example", p)
    audit.record_receipt(AUDIT["receipts"][0], "other.example", p)
    assert audit.kept_receipts("gw.example", p) == AUDIT["receipts"]
    assert len(audit.kept_receipts(None, p)) == 4
    lines = (VEC / "ledger" / "valid.jsonl").read_text().splitlines()
    assert audit.audit_receipts(lines, audit.kept_receipts("gw.example", p), KEY).ok


# --- tenant chains (OAA specs/01 §5.3) -----------------------------------------------------------

TENANT = json.loads((VEC / "tenant-chain" / "expected.json").read_text())


def _tenant_lines(name):
    return (VEC / "tenant-chain" / name.split(" ")[0]).read_text().splitlines()


@pytest.mark.parametrize("case,expect", TENANT["ledger_cases"].items())
def test_tenant_chain_ledger_vectors(case, expect):
    mode = expect["mode"]
    r = audit.verify_ledger(_tenant_lines(case), TENANT["instance_pubkey"], allow_gaps=mode != "full",
                            tenant=TENANT["tenant"] if mode == "tenant" else None)
    assert r.ok is expect["ok"], r.error
    if expect["ok"]:
        assert r.entries == expect["entries"]
        if "tenant_range" in expect:
            assert list(r.tenant_range) == expect["tenant_range"]
    else:
        assert expect["error"] in r.error


@pytest.mark.parametrize("case,expect", TENANT["audit_cases"].items())
def test_tenant_head_audit_vectors(case, expect):
    mode = expect["mode"]
    r = audit.audit_receipts(_tenant_lines(case), TENANT["receipts"], TENANT["instance_pubkey"],
                             allow_gaps=mode != "full", tenant=TENANT["tenant"] if mode == "tenant" else None)
    assert r.ok is expect["ok"], r.problems
    if expect.get("ledger_fails"):
        assert r.problems[0].startswith("ledger does not verify")
        return
    assert r.tenant_checked == expect["tenant_checked"]
    if "checked" in expect:
        assert r.checked == expect["checked"]
    if "problem" in expect:
        assert any(expect["problem"] in p for p in r.problems), r.problems


def test_receipts_command_audits_a_tenants_own_export(tmp_path, monkeypatch):
    """`/receipts audit <export> --tenant <id>`: with nothing but its own records and the receipts
    it kept, a tenant sees a complete export pass, and one with a record left out or cut short fail."""
    from wolfgang.plugins import malgra
    kept = tmp_path / "receipts.jsonl"
    monkeypatch.setattr(audit, "receipts_path", lambda: kept)
    for r in TENANT["receipts"]:
        audit.record_receipt(r, "gw.example", kept)
    said = []
    ctx = type("Ctx", (), {"status": staticmethod(lambda text, kind="": said.append((kind, text)))})()
    vec = VEC / "tenant-chain"
    base = f"--pubkey {TENANT['instance_pubkey']} --host gw.example --tenant 42"

    malgra._cmd_receipts(f"audit {vec / 'tenant-42.jsonl'} {base}", ctx)
    kind, text = said[-1]
    assert kind == "success" and "3 match the tenant's own chain" in text
    assert "complete from tseq 0 to 3" in text

    malgra._cmd_receipts(f"audit {vec / 'tenant-42-omitted.jsonl'} {base}", ctx)
    kind, text = said[-1]
    assert kind == "error" and "left out" in text

    malgra._cmd_receipts(f"audit {vec / 'tenant-42-cut.jsonl'} {base}", ctx)
    kind, text = said[-1]
    assert kind == "error" and "cut short" in text


# --- key rotation (OAA specs/01 §7) ---------------------------------------------------------------

ROT = json.loads((VEC / "key-rotation" / "expected.json").read_text())
ROT_DOC = json.loads((VEC / "key-rotation" / "instance-keys.json").read_text())


def _rot_lines(name):
    return (VEC / "key-rotation" / name.split(" ")[0]).read_text().splitlines()


@pytest.mark.parametrize("case,expect", ROT["ledger_cases"].items())
def test_key_rotation_ledger_vectors(case, expect):
    mode = expect["mode"]
    r = audit.verify_ledger(_rot_lines(case), ROT["keys"][expect["pin"]], allow_gaps=mode != "full",
                            tenant=ROT["tenant"] if mode == "tenant" else None,
                            rotations=ROT_DOC["rotations"] if expect.get("rotations") else None)
    assert r.ok is expect["ok"], r.error
    if expect["ok"]:
        assert r.entries == expect["entries"]
        if "keys" in expect:
            assert len(r.keys) == expect["keys"]
        if "tenant_range" in expect:
            assert list(r.tenant_range) == expect["tenant_range"]
    else:
        assert expect["error"] in r.error


@pytest.mark.parametrize("case,expect", ROT["audit_cases"].items())
def test_receipts_issued_under_each_key_vectors(case, expect):
    mode = expect["mode"]
    r = audit.audit_receipts(_rot_lines(case), ROT["receipts"], ROT["keys"][expect["pin"]],
                             allow_gaps=mode != "full", tenant=ROT["tenant"] if mode == "tenant" else None,
                             rotations=ROT_DOC["rotations"] if expect.get("rotations") else None)
    assert r.ok is expect["ok"], r.problems
    assert r.tenant_checked == expect["tenant_checked"]
    if "checked" in expect:
        assert r.checked == expect["checked"]


def _vector_key(label):
    """The test-only private keys of the OAA vectors are derived from public labels."""
    import hashlib
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


class _Served:
    def __init__(self, doc, status=200):
        self._doc, self.status_code = doc, status

    def json(self):
        return self._doc


def test_agent_follows_a_key_rotation_and_refuses_an_impostor(tmp_path, monkeypatch):
    """A gateway that shows another instance key than the pinned one used to be refused outright.
    Now Wolfgang asks it for its rotation records and walks from the key it pinned: a real
    rotation is followed, anything else is still an impostor."""
    from wolfgang.plugins import malgra
    first, second, third, stranger = (ROT["keys"][k] for k in ("first", "second", "third", "stranger"))
    asked = []
    monkeypatch.setattr(malgra, "_keystore_path", lambda: tmp_path / "malgra_keys.json")
    monkeypatch.setattr(malgra.requests, "get", lambda url, **kw: asked.append(url) or _Served(ROT_DOC))

    assert malgra.keys_after("https://gw.example/v1/", first) == [second, third]
    assert asked[-1] == "https://gw.example/v1/instance-keys"
    assert malgra.keys_after("https://gw.example", second) == [third]
    assert malgra.keys_after("https://gw.example", third) == []
    assert malgra.keys_after("https://gw.example", stranger) == []

    # the handshake: the gateway signs its ephemeral RSA key with its CURRENT instance key
    pem = b"-----BEGIN PUBLIC KEY-----\nephemeral\n-----END PUBLIC KEY-----\n"
    current = _vector_key("oaa test vector: instance key 3")
    sig = current.sign(pem).hex()
    # pinned on first use to the first key: followed, and the new key is pinned from now on
    malgra._save_keystore({"instance:gw.example": first})
    assert malgra._verify_server_identity(pem, "gw.example", sig, third, None, base="https://gw.example") == (False, third)
    assert malgra.cached_instance_pubkey("gw.example") == third
    # pinned in the configuration to the second key: followed for now, with a notice to update it
    assert malgra._verify_server_identity(pem, "gw.example", sig, third, second, base="https://gw.example") == (True, third)

    # an impostor shows its own key and signs with it; no rotation record leads there
    evil = _vector_key("oaa test vector: not an instance key")
    with pytest.raises(Exception, match="MITM"):
        malgra._verify_server_identity(pem, "gw.example", evil.sign(pem).hex(), stranger, first, base="https://gw.example")
    # ... not even with a rotation record it forged (signed with its own key, not the pinned one)
    forged = [json.loads(l) for l in _rot_lines("forged-rotation.jsonl")][-1]
    monkeypatch.setattr(malgra.requests, "get", lambda url, **kw: _Served({"current": stranger, "rotations": [forged]}))
    malgra._save_keystore({"instance:gw.example": first})
    with pytest.raises(Exception, match="MITM"):
        malgra._verify_server_identity(pem, "gw.example", evil.sign(pem).hex(), stranger, None, base="https://gw.example")
    assert malgra.cached_instance_pubkey("gw.example") == first, "the pin is not moved by a failed attempt"
    # a gateway that cannot be asked is treated as before
    monkeypatch.setattr(malgra.requests, "get", lambda url, **kw: _Served({}, status=404))
    with pytest.raises(Exception, match="MITM"):
        malgra._verify_server_identity(pem, "gw.example", sig, third, None, base="https://gw.example")


def test_receipt_signed_with_a_rotated_key_is_verified_and_the_pin_moves(tmp_path, monkeypatch):
    from wolfgang.plugins import malgra
    first, third = ROT["keys"]["first"], ROT["keys"]["third"]
    monkeypatch.setattr(malgra, "_keystore_path", lambda: tmp_path / "malgra_keys.json")
    monkeypatch.setattr(audit, "receipts_path", lambda: tmp_path / "receipts.jsonl")
    monkeypatch.setattr(malgra.requests, "get", lambda url, **kw: _Served(ROT_DOC))
    malgra._save_keystore({"instance:gw.example": first})
    newest = ROT["receipts"][-1]                      # issued under the third key
    info = malgra.record_response_headers({"X-Malgra-Receipt": newest, "X-Malgra-Route": "frontier"},
                                          host="gw.example", base="https://gw.example/v1")
    assert info["receipt"] is not None and info["receipt"]["tenant"] == "42"
    assert malgra.cached_instance_pubkey("gw.example") == third
    assert audit.kept_receipts("gw.example") == [newest]
    # without a way to ask the gateway the receipt stays unverified, as before
    malgra._save_keystore({"instance:gw.example": first})
    info = malgra.record_response_headers({"X-Malgra-Receipt": newest}, host="gw.example")
    assert info["receipt"] is None


def test_governance_statement_vector_decides_as_the_spec_says(tmp_path, monkeypatch):
    """OAA governance-statement.json: for each gateway, Wolfgang's reading of its statement."""
    import time
    from wolfgang.plugins import malgra
    v = json.loads((VEC / "governance-statement.json").read_text())
    monkeypatch.setattr(malgra, "_keystore_path", lambda: tmp_path / "keys.json")
    monkeypatch.setattr(time, "time", lambda: 1767225650.0)                  # the vectors' moment
    cm = {"endpoint": "https://gw.example", "api_key": "sk-1", "malgra_instance_pubkey": v["instance_pubkey"]}
    for name, case in v["cases"].items():
        malgra.reset_statements()
        monkeypatch.setattr(malgra.requests, "get", lambda url, _d=case["document"], **kw: _Served(
            _d if url.endswith("/v1/governance") else {"current": v["instance_pubkey"], "rotations": []}))
        st = malgra.governance_statement(cm)
        assert st is not None and st["_verified"] is True, name
        assert malgra.keeps_private_turns(cm) is case["keeps_private_turns"], name
    malgra.reset_statements()


def test_customer_guard_vector_the_guard_accepts_the_gateways_request():
    """OAA customer-guard.json: Wolfgang's guard verifies the gateway's signed request exactly as
    specified, and refuses it with any field changed."""
    from wolfgang.guard import server
    v = json.loads((VEC / "customer-guard.json").read_text())
    r = v["request"]
    body = r["body"].encode("utf-8")
    h = r["headers"]
    assert server.request_message(r["path"], h["x-malgra-tenant"], h["x-malgra-request-ts"],
                                  h["x-malgra-request-nonce"], body).decode() == r["signed_message"]
    now = v["verify_at"]
    check = server.GatewayCheck([v["gateway_pubkey"]], started=now - 100)
    assert check.check(r["path"], h, body, now=now) is None
    assert check.check(r["path"], h, body, now=now) == "the gateway's signed request was replayed"
    fresh = server.GatewayCheck([v["gateway_pubkey"]], started=now - 100)
    assert fresh.check(r["path"], {**h, "x-malgra-tenant": "43"}, body, now=now) is not None
    assert fresh.check("/v1/chat/completions", h, body, now=now) is not None
    assert fresh.check(r["path"], h, body + b" ", now=now) is not None


# --- the vectors Wolfgang consumes as an agent, and the guard side of customer-guard.json --------

def test_request_attestation_vector_is_the_oaa_one_and_reproduced():
    """OAA request-attestation.json (the same file as tests/data/attestation-vector.json): the
    canonical form and prompt_sha256 Wolfgang signs, and the vector's token verifies as an
    attestation with that hash."""
    import jwt as pyjwt
    v = json.loads((VEC / "request-attestation.json").read_text())
    assert v == json.loads((Path(__file__).parent / "data" / "attestation-vector.json").read_text())
    assert malgra.canonical_json(v["body"]) == v["canonical"]
    assert malgra.prompt_sha256(v["body"]) == v["prompt_sha256"]
    claims = pyjwt.decode(v["attestation_jwt"], v["rsa_public_key_pem"], algorithms=["RS256"],
                          audience=v["claims"]["aud"], options={"verify_exp": False})
    assert claims == v["claims"] and claims["prompt_sha256"] == malgra.prompt_sha256(v["body"])


def _channel_v3_gateway(v, seen):
    """A stand-in gateway that answers exactly as channel-v3.json says, and checks what Wolfgang sends."""
    import base64
    from cryptography.hazmat.primitives import hpke
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    hs, req, resp = v["handshake"], v["request"], v["unary_response"]

    class R:
        def __init__(self, body=None, headers=None, content=b""):
            self.status_code, self._body, self.headers, self.content = 200, body, headers or {}, content
            self.text = json.dumps(body) if body is not None else ""

        def raise_for_status(self):
            pass

        def json(self):
            return self._body

    class Gateway:
        def post(self, url, json=None, data=None, headers=None, **kw):
            if url.endswith("/secure/handshake"):
                seen["hello"] = json
                return R({"version": 3, "session_id": hs["session_id"], "kem_public_key": hs["kem_public_key"],
                          "server_sig": hs["server_sig"], "server_pubkey": hs["server_pubkey"]})
            if url.endswith("/secure/handshake/finish"):
                suite = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
                kem = X25519PrivateKey.from_private_bytes(bytes.fromhex(hs["kem_private_key_hex"]))
                seen["secret"] = suite.decrypt(base64.b64decode(json["cipher"]), kem,
                                               info=hs["transcript"].encode()).hex()
                return R({"status": "ok", "confirm": hs["confirm"]})
            nonce, sealed = data[:12], data[12:]
            seen["clear_headers"] = dict(headers)
            seen["envelope"] = AESGCM(bytes.fromhex(hs["k_c2s_hex"])).decrypt(nonce, sealed, req["aad"].encode())
            return R(headers={"X-Malgra-Encrypted": "unary"}, content=bytes.fromhex(resp["sealed_hex"]))
    return Gateway()


def test_channel_v3_vector_client_side(tmp_path, monkeypatch):
    """OAA channel-v3.json, the agent's half: the handshake proof, the signed X25519 key, the HPKE
    seal of the secret (it opens with the gateway's key and the transcript as info), the keys and
    confirmation, the sealed request with its headers inside, and the opening of the answer."""
    from wolfgang import app
    v = json.loads((VEC / "channel-v3.json").read_text())
    hs, req, resp = v["handshake"], v["request"], v["unary_response"]
    # the pieces, one by one
    assert malgra.channel_v2_proof(hs["pre_shared_secret"], hs["client_nonce"], hs["ts"], malgra.CHANNEL_V3) == hs["proof"]
    assert malgra.channel_transcript(malgra.CHANNEL_V3, hs["session_id"], hs["client_nonce"], hs["kem_public_key"],
                                     hs["server_pubkey"]).decode() == hs["transcript"]
    k_c2s, k_s2c, confirm = malgra.channel_v2_keys(bytes.fromhex(hs["secret_bytes_hex"]), hs["session_id"],
                                                   hs["client_nonce"], hs["kem_public_key"], hs["server_pubkey"],
                                                   label=malgra.CHANNEL_V3)
    assert (k_c2s.hex(), k_s2c.hex(), confirm) == (hs["k_c2s_hex"], hs["k_s2c_hex"], hs["confirm"])

    # the whole exchange, with the vector's nonce, time and secret
    monkeypatch.setattr(malgra, "_keystore_path", lambda: tmp_path / "keys.json")
    malgra._CHANNELS.clear()
    seen = {}
    monkeypatch.setattr(malgra, "requests", _channel_v3_gateway(v, seen))
    monkeypatch.setattr(malgra.secrets, "token_hex", lambda n=16: hs["client_nonce"])
    monkeypatch.setattr(malgra.time, "time", lambda: float(hs["ts"]))
    randoms = {32: bytes.fromhex(hs["secret_bytes_hex"]), 12: bytes.fromhex(req["nonce_hex"])}
    monkeypatch.setattr(malgra.os, "urandom", lambda n: randoms[n])
    attestation = json.loads(req["envelope"])["headers"]["x-malgra-attestation"]
    out = malgra.request("http://localhost", "http://localhost/chat/completions", json.loads(req["body"]),
                         "test-only-agent-token", hs["pre_shared_secret"], stream_consumer=app._consume_openai_stream,
                         parse_unary=lambda data: data, instance_pubkey=hs["server_pubkey"], attestation=attestation)
    assert seen["hello"] == {"versions": hs["versions"], "client_nonce": hs["client_nonce"], "ts": hs["ts"],
                             "proof": hs["proof"]}
    assert seen["secret"] == hs["secret_bytes_hex"]
    import base64
    sent, want = json.loads(seen["envelope"]), json.loads(req["envelope"])
    # the credentials travel sealed, inside it: the vector's headers, and each x-malgra- one also
    # under its oaa- name with the same value (OAA specs/00 §2.1)
    assert {k: v for k, v in sent["headers"].items() if not k.startswith("oaa-")} == want["headers"]
    assert {k: v for k, v in sent["headers"].items() if k.startswith("oaa-")} == \
        {"oaa-" + k[len("x-malgra-"):]: v for k, v in want["headers"].items() if k.startswith("x-malgra-")}
    assert json.loads(base64.b64decode(sent["body_b64"])) == json.loads(base64.b64decode(want["body_b64"]))
    assert not any(k.lower() in ("authorization", "x-malgra-attestation", "oaa-attestation")
                   for k in seen["clear_headers"])
    assert out == json.loads(resp["plaintext"])
    ch = malgra._CHANNELS["http://localhost"]
    assert ch.version == 3 and ch.pinned is True and ch.instance_pubkey == hs["server_pubkey"]
    # sealing the vector's exact envelope with its nonce gives its exact bytes (AES-GCM is deterministic)
    assert ch.seal_request(req["envelope"].encode())[0].hex() == req["sealed_hex"]
    malgra._CHANNELS.clear()


def test_smcp_v4_vector_client_side():
    """OAA smcp-v4.json, the agent's half of SMCP 4.0: the hello, the server's signed answer checked
    against the pinned key, the transcript, the session keys and id, the agent's key proof, and
    every message sealed or opened in its place."""
    import base64
    from wolfgang.plugins.smcp_native import _v4 as v4
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    v = json.loads((VEC / "smcp-v4.json").read_text())
    keys, hello, answer = v["keys"], v["hello"], v["answer"]
    hs = v4.ClientHandshake(hello["client_id"], offered=hello["versions"],
                            identity=v4.identity_from_hex(keys["client_identity_seed_hex"]),
                            _eph=X25519PrivateKey.from_private_bytes(bytes.fromhex(keys["client_ephemeral_private_hex"])),
                            _nonce=hello["nonce"])
    assert hs.hello() == hello
    t = v4.transcript(hello["client_id"], hello["nonce"], hello["eph"], hello["versions"], answer["node_id"],
                      answer["nonce"], answer["eph"], answer["server_key"])
    assert t.decode() == v["transcript"]
    assert v4.server_signed(t).decode() == v["server_signed"] and v4.client_signed(t).decode() == v["client_signed"]
    with pytest.raises(v4.V4Error, match="pinned"):
        v4.ClientHandshake(hello["client_id"], offered=hello["versions"], _nonce=hello["nonce"]).finish(
            answer, pinned_server_keys=["00" * 32])
    session = hs.finish(answer, pinned_server_keys=[keys["server_key"]])
    assert session.session_id == v["session_id"] and session.transcript.decode() == v["transcript"]
    assert (session._send_key.hex(), session._recv_key.hex()) == (v["k_c2s_hex"], v["k_s2c_hex"])
    assert hs.proof(session) == v["client_proof"]                      # ed25519 is deterministic
    for m in v["messages"]:
        env = m["envelope"]
        if m["direction"] == "c2s":
            nonce = base64.b64decode(env["payload"]["ct"])[:12]
            assert session.send_seq == env["seq"]
            assert session.wrap(env["type"], json.loads(m["plaintext"]), msg_id=env["id"], ts=env["timestamp"],
                                nonce=nonce) == env
        else:
            assert session.unwrap(env, now=env["timestamp"]) == (env["id"], env["type"], json.loads(m["plaintext"]))
    # an altered answer does not verify
    with pytest.raises(v4.V4Error):
        v4.ClientHandshake(hello["client_id"], offered=hello["versions"], _nonce=hello["nonce"]).finish(
            dict(answer, sig="00" * 64), pinned_server_keys=[keys["server_key"]])


def test_control_plane_payload_vector_what_an_agent_has_to_do_with_it():
    """OAA control-plane-payload.json. Wolfgang is never a control plane and never receives a
    payload: accepting one (its signature, recency, replay) is the gateway's side. What the agent
    does with it is the credential: the payload maps the SHA-256 of a caller's credential to its
    profile, and Wolfgang sends a hosted gateway its api_key unchanged as the bearer, so the key the
    map names is the hash of exactly what Wolfgang sends. The signature check is the plain ed25519
    check over the exact bytes that Wolfgang's audit code uses for everything the gateway signs."""
    import hashlib
    v = json.loads((VEC / "control-plane-payload.json").read_text())
    body = jcs.loads_strict(v["cases"]["signed"]["body"])
    (cred_hash, entry), = body["profiles"].items()
    cm = {"endpoint": "https://gw.example", "api_key": "test"}
    assert hashlib.sha256(malgra.resolve_bearer(cm).encode()).hexdigest() == cred_hash
    assert entry == {"profile": "governed", "tenant": "42"} and entry["profile"] in body["definitions"]
    for name, case in v["cases"].items():
        signed = bool(case["signature"]) and audit._ed25519_ok(v["control_plane_pubkey"], case["body"].encode("utf-8"),
                                                              case["signature"])
        # the cases that fail on signature alone; recency and replay are the gateway's rules
        assert signed is (case["ok"] or case.get("error") in ("replayed", "not recent")), name


def test_customer_guard_vector_verdict_half_as_wolfgangs_guard_makes_it(monkeypatch):
    """OAA customer-guard.json, the answer half. Wolfgang's guard is the side that makes verdicts;
    refusing a bad one is the gateway's side. For the vector's request Wolfgang's guard signs a
    verdict of the vector's shape: bound to the same prompt_sha256, one customer.guard check whose
    labels carry the PII kinds and count, and an envelope that agrees with them, which each of the
    vector's refused verdicts does not."""
    import jwt as pyjwt
    from wolfgang.guard import config, evaluate, sign
    v = json.loads((VEC / "customer-guard.json").read_text())
    key_pem = json.loads((VEC / "request-attestation.json").read_text())["rsa_private_key_pem"].encode()
    assert sign.public_pem(key_pem).strip() == v["guard_public_key_pem"].strip()   # the vectors' test-only guard key
    good = pyjwt.decode(v["verdict"]["attestation"], v["guard_public_key_pem"], algorithms=["RS256"],
                        audience=v["audience"], options={"verify_exp": False})
    request = jcs.loads_strict(v["request"]["body"])["request"]

    monkeypatch.setattr(evaluate, "_ask_model", lambda cfg, window: {
        "privacy": "confidential", "security": "none", "intent": "question", "complexity": "low",
        "injection": False, "entities": [{"kind": "NAME", "text": "Jan de Vries"}]})
    cfg = config.GuardConfig(guard_id=v["guard_id"], audience=v["audience"], key_file="",
                             upstream=config.Upstream(base_url="http://127.0.0.1:9/v1", evaluate_model="customer-model",
                                                      answer_model="customer-model"))
    out = evaluate.evaluate(cfg, key_pem, request)
    mine = pyjwt.decode(out["attestation"], v["guard_public_key_pem"], algorithms=["RS256"], audience=v["audience"])
    assert mine["sub"] == good["sub"] and mine["prompt_sha256"] == good["prompt_sha256"]
    assert mine["model"] == good["model"]
    (check,), (want,) = mine["checks"], good["checks"]
    assert check["name"] == want["name"] == "customer.guard" and check["verdict"] == want["verdict"]
    for label, value in want["labels"].items():
        assert check["labels"][label] == value, label
    assert out["pii"] == v["verdict"]["pii"]

    def agrees(envelope, labels):
        kinds = labels.get("pii_kinds")
        return ("pii_count" in labels and len(envelope["pii"]) == labels["pii_count"]
                and all(p["kind"] in kinds for p in envelope["pii"]))

    assert agrees(out, check["labels"]) and agrees(v["verdict"], want["labels"])
    for name, case in v["refused_verdicts"].items():
        claims = pyjwt.decode(case["envelope"]["attestation"], options={"verify_signature": False})
        bound = claims["prompt_sha256"] == sign.sha256_of(request)
        assert not (bound and agrees(case["envelope"], claims["checks"][0]["labels"])), name


def test_sandbox_voucher_vectors_as_wolfgangs_launcher_makes_them(tmp_path, monkeypatch):
    """OAA sandbox-voucher.json and sandbox-voucher-bound.json, made by Wolfgang's launcher from the
    vectors' test-only launcher key. config_hash is checked against the TEXT of specs/05 §1
    (canonical_sha256 of profile, network_mode, egress, ingress and readonly), computed here by hand;
    the token must equal the vector's whenever the vector's config_hash follows that text."""
    import hashlib
    from wolfgang.sandbox import voucher
    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))
    plain = json.loads((VEC / "sandbox-voucher.json").read_text())
    (tmp_path / "sandbox_launcher.key").write_text(plain["launcher_seed_TEST_ONLY"] + "\n")
    for name in ("sandbox-voucher.json", "sandbox-voucher-bound.json"):
        v = json.loads((VEC / name).read_text())
        assert v["launcher_pubkey"] == plain["launcher_pubkey"] == voucher.public_key_hex()
        b = v["body"]
        text_hash = hashlib.sha256(jcs.canonical({"profile": b["profile"], "network_mode": b["network_mode"],
                                                  "egress": b["egress"], "ingress": b["ingress"],
                                                  "readonly": b["readonly"]}).encode()).hexdigest()
        profile = {"name": b["profile"], "network": {"mode": b["network_mode"], "egress_allow": list(reversed(b["egress"])),
                                                     "publish": [str(p) for p in b["ingress"]]}}
        token = voucher.mint_voucher(profile, agent=b["agent"], launcher_id=v["launcher_id"], ttl_secs=b["exp"] - b["iat"],
                                     now=b["iat"], cnf=b.get("cnf"), image=b.get("image"))
        mine = voucher.verify_voucher(token, v["launcher_pubkey"], now=v["verify_at"])
        assert mine == dict(b, config_hash=text_hash), name
        assert voucher.posture_hash(mine) == text_hash
        # the vectors follow specs/05 §1 now: the launcher makes the identical token
        assert b["config_hash"] == text_hash, name
        assert token == v["voucher"], name


# --- retention (OAA specs/12) through /receipts ------------------------------------------------------

def test_receipts_command_audits_a_pruned_ledger_and_a_posture(tmp_path, monkeypatch):
    """A ledger the gateway pruned under its retention period still audits: receipts that pin a
    deleted head are counted as before the retained part, not as contradictions. A ledger cut
    further than the gateway recorded fails."""
    from wolfgang.plugins import malgra
    ret = json.loads((VEC / "retention" / "expected.json").read_text())
    kept = tmp_path / "receipts.jsonl"
    monkeypatch.setattr(audit, "receipts_path", lambda: kept)
    for r in ret["receipts"]:
        audit.record_receipt(r, "gw.example", kept)
    said = []
    ctx = type("Ctx", (), {"status": staticmethod(lambda text, kind="": said.append((kind, text)))})()
    base = f"--pubkey {ret['instance_pubkey']} --host gw.example"

    malgra._cmd_receipts(f"audit {VEC / 'retention' / 'pruned-once.jsonl'} {base}", ctx)
    kind, text = said[-1]
    assert kind == "success", text
    assert "before" not in text.split("\n")[0] and "deleted under its retention period" in text
    assert "180-day period" in text

    malgra._cmd_receipts(f"audit {VEC / 'retention' / 'cut-too-far.jsonl'} {base}", ctx)
    kind, text = said[-1]
    assert kind == "error" and "more was removed than was recorded" in text

    doc = VEC / "posture-attestation.json"
    malgra._cmd_receipts(f"posture {doc} --pubkey {KEY} --ledger {VEC / 'ledger' / 'valid.jsonl'}", ctx)
    kind, text = said[-1]
    assert kind == "success" and "bound to the ledger" in text
    malgra._cmd_receipts(f"posture {doc} --pubkey {'00' * 32}", ctx)
    assert said[-1][0] == "error"


# --- OAA 1.2 and 1.4 receipts through Wolfgang's own check (specs/03 §1, §2 steps 6 and 7) -----

R12 = json.loads((VEC / "receipt-1.2.json").read_text())
R14 = json.loads((VEC / "receipt-1.4.json").read_text())


def test_receipt_12_fields_verify_in_wolfgangs_check():
    """A receipt naming how the caller was identified, the policy hash, the detectors and the
    hash of the bytes sent verifies, bound to its request; so do the asserted and token forms."""
    facts = malgra.verify_receipt(R12["receipt"], R12["instance_pubkey"], R12["request"])
    assert facts == R12["body"]
    assert (facts["caller_id"], facts["caller_key"]) == ("attested", "pinned")
    assert malgra.verify_receipt(R12["asserted"], R12["instance_pubkey"])["caller_id"] == "asserted"
    assert malgra.verify_receipt(R12["token"], R12["instance_pubkey"])["caller_key"] == "resolver"


@pytest.mark.parametrize("case", R12["reject"], ids=lambda c: c["reason"])
def test_receipt_12_bad_fields_are_rejected_by_wolfgang(case):
    """Every one is validly signed: only the field rules reject it."""
    assert malgra.verify_receipt(case["receipt"], R12["instance_pubkey"]) is None


@pytest.mark.parametrize("name,request_key", [("refusal", "request"), ("caller_refusal", "request"),
                                              ("pii_refusal", "pii_request"), ("no_policy", "request")])
def test_receipt_14_refusals_verify_in_wolfgangs_check(name, request_key):
    facts = malgra.verify_receipt(R14[name], R14["instance_pubkey"], R14[request_key])
    assert facts is not None and facts["route"] == "none" and "sent_sha256" not in facts
    if name == "refusal":
        assert facts == R14["body"]
    if name == "pii_refusal":
        assert facts["rule"] == "pii_block" and [d["name"] for d in facts["detectors"]] == ["builtin", "custom"]
    if name == "no_policy":
        assert "policy_hash" not in facts


@pytest.mark.parametrize("case", R14["reject"], ids=lambda c: c["reason"])
def test_receipt_14_bad_refusals_are_rejected_by_wolfgang(case):
    assert malgra.verify_receipt(case["receipt"], R14["instance_pubkey"]) is None


def test_refusal_path_keeps_a_14_refusal_and_reports_one_that_names_sent_bytes(app_mod):
    """check_refusal, what Wolfgang runs on a 403 from the gateway: a 1.4 refusal is verified
    and kept for `/receipts audit`; one that names bytes sent to a provider is a problem."""
    key = R14["instance_pubkey"]
    ok = malgra.check_refusal({"X-Malgra-Receipt": R14["refusal"]}, 403, instance_pubkey=key,
                              host="gw.example", request=R14["request"])
    assert ok is None
    assert R14["refusal"] in audit.kept_receipts("gw.example")
    sent = next(c for c in R14["reject"] if "bytes sent" in c["reason"])
    problem = malgra.check_refusal({"X-Malgra-Receipt": sent["receipt"]}, 403, instance_pubkey=key,
                                   host="gw.example")
    assert problem and "does not verify" in problem
    assert sent["receipt"] not in audit.kept_receipts("gw.example")


# --- OAA 1.3 key commitments: what Wolfgang follows (specs/01 §7.4, §7.5) ----------------------

KC = json.loads((VEC / "key-commitment" / "expected.json").read_text())


def _kc_doc(name):
    return json.loads((VEC / "key-commitment" / name).read_text())


def test_agent_follows_rotations_with_possession_and_refuses_a_resigned_one(tmp_path, monkeypatch):
    """The gateway's own key document (rotations that carry the new key's possession signature
    and a commitment to the key after it) is followed from the pinned key; a rotation whose
    possession signature was made again by the retired key is not."""
    from wolfgang.plugins import malgra as m
    keys = KC["keys"]
    monkeypatch.setattr(m, "_keystore_path", lambda: tmp_path / "malgra_keys.json")
    monkeypatch.setattr(m.requests, "get", lambda url, **kw: _Served(_kc_doc("instance-keys.json")))
    assert m.keys_after("https://gw.example", keys["first"]) == [keys["second"], keys["third"]]
    monkeypatch.setattr(m.requests, "get", lambda url, **kw: _Served(_kc_doc("resigned-rotation.json")))
    assert m.keys_after("https://gw.example", keys["first"]) == []


def test_posture_that_names_its_build_verifies_in_wolfgangs_posture_check():
    p = json.loads((VEC / "posture-build.json").read_text())
    body = audit.verify_posture(p, R12["instance_pubkey"])
    assert "build" in body
