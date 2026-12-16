"""A fourth audit against OAA: each finding, held to the text of the specification.

- guard: a chat turn with tools, tool results or images is refused, not dropped, when the guard's
  model speaks the Anthropic API (specs/11 §3); a body that repeats a key is refused (00 §3); the
  health answer cannot be taken for a verdict (11 §7);
- channel: an instance key pinned on first use is enforced when the handshake comes unsigned (06 §1);
- posture attestations need ledger and config_hash (02 §2), vouchers "v": 1 (05 §2);
- a governance statement that fails verification never makes a gateway private, and floor is
  read (02 §5); only the signed receipt says where a private turn went, and guard_hosted is not
  the customer's own model (03 §1, 11);
- SMCP 4.0 follows a server's signed key rotations (01 §7, 08 §9);
- the launcher's vouchers live minutes and are issued anew while the container runs (05 §3),
  their config_hash covers the enforced posture (05 §1).
"""
import base64
import hashlib
import json
from pathlib import Path

import jwt
import pytest
import requests

from wolfgang.core import jcs
from wolfgang.plugins import malgra

VEC = Path(__file__).parent / "data" / "oaa"


# --- guard ---------------------------------------------------------------------------------------

from tests.test_guard_service import AUD, REQ, guard, verify  # noqa: E402,F401  (fixture)


@pytest.mark.parametrize("body", [
    dict(REQ, tools=[{"type": "function", "function": {"name": "t", "parameters": {}}}]),
    {"model": "x", "messages": [{"role": "user", "content": "q"},
                                {"role": "assistant", "content": None,
                                 "tool_calls": [{"id": "c", "type": "function", "function": {"name": "t", "arguments": "{}"}}]},
                                {"role": "tool", "tool_call_id": "c", "content": "4"}]},
    {"model": "x", "messages": [{"role": "user", "content": [
        {"type": "text", "text": "what is this?"},
        {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]}]},
])
def test_chat_turn_with_tools_or_images_is_refused_for_an_anthropic_model(monkeypatch, body):
    from wolfgang.guard import answer, config, upstream
    cfg = config.GuardConfig(guard_id="g", audience=[AUD], key_file="",
                             upstream=config.Upstream(base_url="https://api.example/v1", evaluate_model="m",
                                                      answer_model="m", api="anthropic"))
    monkeypatch.setattr(upstream, "chat", lambda up, b: pytest.fail("nothing may reach the model"))
    with pytest.raises(answer.AnswerError) as exc:
        answer.openai(cfg, b"", body)
    assert exc.value.status == 400 and "text turns only" in str(exc.value)
    # the translation itself refuses too, whoever calls it
    with pytest.raises(upstream.UpstreamError):
        upstream._to_anthropic(body)


def test_text_turns_still_reach_an_anthropic_model_with_developer_text():
    from wolfgang.guard import upstream
    out = upstream._to_anthropic({"model": "m", "messages": [{"role": "developer", "content": "be brief"},
                                                             {"role": "user", "content": [{"type": "text", "text": "hi"}]}]})
    assert out["system"] == "be brief" and out["messages"] == [{"role": "user", "content": "hi"}]


def test_guard_refuses_a_body_that_repeats_a_key(guard):
    raw = '{"request": {"model": "x", "messages": [{"role": "user", "content": "a"}], "messages": []}}'
    r = requests.post(guard.base + "/v1/guard/evaluate", data=raw, headers={"Content-Type": "application/json"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "duplicate_keys"
    assert guard.fake.calls == 0
    r = requests.post(guard.base + "/v1/chat/completions", data='{"model":"a","model":"b","messages":[]}')
    assert r.status_code == 400 and r.json()["error"]["code"] == "duplicate_keys"


def test_health_answer_is_not_shaped_like_a_verdict(guard):
    h = requests.get(guard.base + "/v1/guard/health").json()
    claims = verify(h["attestation"], guard.pub)
    assert jwt.get_unverified_header(h["attestation"])["typ"] == "oaa-guard-health+jwt"
    assert "checks" not in claims and "model" not in claims and "output_sha256" not in claims
    # it still proves the registered key and binds its probe, for the link test
    assert claims["sub"] == "acme-guard" and claims["prompt_sha256"] == jcs_sha(h["probe"])


def jcs_sha(v):
    return hashlib.sha256(jcs.canonical(v).encode()).hexdigest()


# --- channel -------------------------------------------------------------------------------------

def test_unsigned_handshake_is_refused_when_the_instance_key_was_pinned_on_first_use(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    monkeypatch.setattr(malgra, "_keystore_path", lambda: tmp_path / "keys.json")
    malgra._CHANNELS.clear()
    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    class R:
        status_code, text = 200, ""

        def raise_for_status(self):
            pass

        def json(self):
            return {"session_id": "s", "public_key": pem}          # no server_sig, no server_pubkey

    finished = []
    monkeypatch.setattr(malgra, "requests", type("Q", (), {
        "post": staticmethod(lambda url, **kw: finished.append(url) or R())}))
    malgra._save_keystore({"instance:localhost": "ab" * 32})
    ch = malgra.MalgraSecureChannel("http://localhost")
    with pytest.raises(malgra.ChannelError, match="did not sign its handshake"):
        ch.handshake()
    assert not any(u.endswith("/finish") for u in finished), "no secret is sent"
    assert "localhost" not in malgra._load_keystore(), "the weaker RSA pin is not taken instead"


# --- posture attestations and vouchers -------------------------------------------------------------

def test_posture_attestation_needs_ledger_and_config_hash():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from wolfgang.plugins.malgra import audit
    sk = Ed25519PrivateKey.generate()
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    def doc(body):
        return {"attestation": body, "pubkey": pub, "sig": sk.sign(jcs.canonical(body).encode()).hex()}

    full = {"ts": 1, "config_hash": "c0", "ledger": {"next_seq": 1, "head_hash": "00" * 32}}
    assert audit.verify_posture(doc(full), pub) == full
    for missing in ("ledger", "config_hash"):
        with pytest.raises(audit.AuditError, match="not a posture attestation"):
            audit.verify_posture(doc({k: x for k, x in full.items() if k != missing}), pub)
    # a signed governance statement is not one either
    with pytest.raises(audit.AuditError):
        audit.verify_posture(doc({"kind": "governance", "ts": 1, "config_hash": "c0"}), pub)


def _signed_voucher(raw_body: bytes) -> str:
    from wolfgang.sandbox import voucher
    key = voucher.load_or_create_key()
    return f"sbx1.{base64.urlsafe_b64encode(raw_body).decode().rstrip('=')}.{key.sign(raw_body).hex()}"


def test_voucher_must_be_version_1_without_repeated_keys(tmp_path, monkeypatch):
    import time
    from wolfgang.sandbox import voucher
    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))
    now = int(time.time())
    body = {"v": 1, "launcher": "default", "agent": "a", "profile": "p", "network_mode": "none", "egress": [],
            "ingress": [], "readonly": True, "config_hash": "c", "iat": now, "exp": now + 60}
    pub = voucher.public_key_hex()
    assert voucher.verify_voucher(_signed_voucher(jcs.canonical(body).encode()), pub) == body
    for v in (2, "1", True, None):
        b = dict(body, v=v) if v is not None else {k: x for k, x in body.items() if k != "v"}
        assert voucher.verify_voucher(_signed_voucher(jcs.canonical(b).encode()), pub) is None, v
    repeated = jcs.canonical(body)[:-1] + ',"profile":"other"}'
    assert voucher.verify_voucher(_signed_voucher(repeated.encode()), pub) is None


def test_voucher_config_hash_is_the_enforced_posture(tmp_path, monkeypatch):
    """OAA specs/05 §1: canonical_sha256 of profile, network_mode, egress, ingress and readonly as
    enforced. Settings the voucher does not state (limits, mounts) do not move it."""
    from wolfgang.sandbox import profiles, voucher
    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))
    profile = {"name": "dev", "network": {"mode": "proxy", "egress_allow": ["b.example", "a.example"],
                                          "publish": ["8080:80"]}, "limits": {"memory": "4g"}}
    body = voucher.verify_voucher(voucher.mint_voucher(profile), voucher.public_key_hex())
    want = jcs_sha({"profile": "dev", "network_mode": "proxy", "egress": ["a.example", "b.example"],
                    "ingress": [8080], "readonly": True})
    assert body["config_hash"] == want == profiles.profile_sha256(profile)
    assert profiles.profile_sha256(dict(profile, limits={"memory": "8g"})) == want
    assert profiles.profile_sha256(dict(profile, network={"mode": "open"})) != want


def test_vouchers_live_minutes_and_are_issued_anew_while_the_container_runs(tmp_path, monkeypatch):
    import time
    from wolfgang.sandbox import launcher, voucher
    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))
    assert voucher.DEFAULT_TTL_SECS <= 900 and voucher.REFRESH_SECS * 3 <= voucher.DEFAULT_TTL_SECS
    profile = {"name": "dev", "network": {"mode": "none"}}
    ev = launcher.stage_evidence(profile, "", image="sha256:" + "ab" * 32)
    pub = voucher.public_key_hex()
    first = voucher.verify_voucher(ev.voucher.read_text(), pub)
    assert first["exp"] - first["iat"] == voucher.DEFAULT_TTL_SECS
    old_text = ev.voucher.read_text()
    inode = ev.voucher.stat().st_ino
    later = int(time.time()) + 400
    token = launcher.refresh_voucher(ev, profile, now=later)
    new_text = ev.voucher.read_text()
    assert new_text == token + "\n" and len(new_text) == len(old_text)
    assert ev.voucher.stat().st_ino == inode, "rewritten in place: the container's bind mount sees it"
    second = voucher.verify_voucher(token, pub, now=later)
    assert second["iat"] == later and {k: second[k] for k in ("cnf", "image", "agent", "config_hash")} == \
        {k: first[k] for k in ("cnf", "image", "agent", "config_hash")}
    # the thread does it on its own, and stops when told (the container ended)
    r = launcher.VoucherRefresh(ev, profile, every=0.02)
    r.start()
    deadline = time.time() + 5
    while r.refreshed < 2 and time.time() < deadline:
        time.sleep(0.02)
    r.stop()
    r.join(2)
    assert r.refreshed >= 2 and not r.is_alive()
    launcher.discard_evidence(ev)


def test_a_voucher_read_during_a_rewrite_is_read_again(tmp_path, monkeypatch):
    from wolfgang.core import sandbox_status
    good = "sbx1." + base64.urlsafe_b64encode(b'{"v":1}').decode().rstrip("=") + "." + "ab" * 64
    assert sandbox_status._voucher_shaped(good)
    assert not sandbox_status._voucher_shaped(good[:40])
    path = tmp_path / "voucher"
    reads = iter([good[:30], good])
    monkeypatch.setattr(sandbox_status, "get_sandbox_status", lambda: {"voucher_path": str(path)})
    monkeypatch.setattr(Path, "read_text", lambda self, encoding=None: next(reads))
    monkeypatch.setattr(sandbox_status.time, "sleep", lambda s: None)
    assert sandbox_status.read_voucher() == good


# --- governance statements, floor and receipts -----------------------------------------------------

def _keys():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sk = Ed25519PrivateKey.generate()
    return sk, sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


class _Served:
    def __init__(self, doc, status=200):
        self._doc, self.status_code = doc, status
        self.text = json.dumps(doc)

    def json(self):
        return self._doc


@pytest.fixture
def gateway(tmp_path, monkeypatch):
    """A gateway whose statement the test sets; the instance key is pinned in the model's config."""
    import time
    sk, pub = _keys()
    monkeypatch.setattr(malgra, "_keystore_path", lambda: tmp_path / "keys.json")
    served = {}

    def get(url, **kw):
        if url.endswith("/v1/instance-keys"):
            return _Served({"current": pub, "rotations": []})
        return _Served(served["doc"])
    monkeypatch.setattr(malgra.requests, "get", get)

    def serve(private_turns, key=None, **over):
        body = {"kind": "governance", "ts": int(time.time()), "instance": "gw", "ver": "1", "config_hash": "c0",
                "private_turns": private_turns}
        body.update(over)
        served["doc"] = {"statement": body, "sig": (key or sk).sign(jcs.canonical(body).encode()).hex(), "pubkey": pub}
        malgra.reset_statements()
    yield type("GW", (), {"serve": staticmethod(serve), "cm": {"endpoint": "https://gw.example", "api_key": "k",
                                                                "malgra_instance_pubkey": pub}})
    malgra.reset_statements()


def test_a_statement_that_fails_verification_never_makes_a_gateway_private(gateway):
    other, _ = _keys()
    keeps = {"honoured": True, "from": "confidential", "kept_on": ["local"], "otherwise": "refuse"}
    gateway.serve(keeps)
    assert malgra.keeps_private_turns(gateway.cm) is True and malgra.private_turns_here(gateway.cm)[0] is True
    gateway.serve(keeps, key=other)                                      # a bad signature
    assert malgra.keeps_private_turns(gateway.cm) is False
    ok, why = malgra.private_turns_here(gateway.cm)
    assert ok is False and "does not verify" in why
    gateway.serve(keeps, ts=1_600_000_000)                               # an old one
    assert malgra.keeps_private_turns(gateway.cm) is False


def test_a_gateway_that_only_refuses_private_turns_is_not_sent_them(gateway):
    gateway.serve({"honoured": True, "from": "confidential", "kept_on": [], "otherwise": "refuse"})
    assert malgra.keeps_private_turns(gateway.cm) is True                # by the specs/02 §5 predicate
    ok, why = malgra.private_turns_here(gateway.cm)
    assert ok is False and "only refuse" in why                          # but nothing is sent there


def test_floor_is_read_and_a_statement_that_contradicts_it_keeps_nothing(gateway):
    gateway.serve({"honoured": True, "from": "confidential", "kept_on": ["local"], "otherwise": "refuse",
                   "floor": "private"})
    assert malgra.statement_floor(gateway.cm) == "private" and malgra.keeps_private_turns(gateway.cm) is True
    gateway.serve({"honoured": True, "from": "confidential", "kept_on": ["local"], "otherwise": "refuse",
                   "floor": "confidential"})
    assert malgra.statement_floor(gateway.cm) == "confidential"
    gateway.serve({"honoured": True, "from": "confidential", "kept_on": ["local"], "otherwise": "forward",
                   "floor": "private"})
    assert malgra.keeps_private_turns(gateway.cm) is False
    gateway.serve({"honoured": True, "kept_on": ["local"], "otherwise": "refuse", "floor": "anything"})
    assert malgra.statement_floor(gateway.cm) is None


def test_guard_hosted_counts_only_when_the_person_chose_it(gateway):
    gateway.serve({"honoured": True, "from": "confidential", "kept_on": ["guard_hosted"], "otherwise": "refuse"})
    assert malgra.keeps_private_turns(gateway.cm) is False
    chosen = dict(gateway.cm, accept_guard_hosted=True)
    assert malgra.keeps_private_turns(chosen) is True and malgra.private_turns_here(chosen)[0] is True


def test_the_floor_makes_every_turn_to_that_gateway_private(app_mod, monkeypatch):
    from wolfgang.plugins.guardian import triage
    from tests.test_triage import _cfg, _Provider
    monkeypatch.setattr(app_mod, "MODEL", "", raising=False)
    monkeypatch.setattr(app_mod, "_content_guard", lambda: None)
    _cfg(app_mod, triage_llm=False, default_model="sealed")
    triage.reset_session()
    monkeypatch.setattr(triage, "gateway_floor", lambda model: "private" if model == "sealed" else None)
    res = triage.classify_turn("what is two plus two")                 # nothing private in the text
    assert res["force_private"] and res["floor"] == "private" and triage.active_private()
    triage.reset_session()
    monkeypatch.setattr(triage, "gateway_floor", lambda model: "restricted" if model == "sealed" else None)
    assert triage.classify_turn("what is two plus two")["privacy"] == "restricted"
    # a call to that gateway is private even before any turn was classified: it goes to the private model
    triage.reset_session()
    monkeypatch.setattr(triage, "gateway_floor", lambda model: "private" if model == "sealed" else None)
    monkeypatch.setattr(triage, "is_private_model", lambda model, cfg: model == "local-private")
    prov = _Provider(app_mod)
    monkeypatch.setattr(app_mod, "select_provider", lambda **k: prov)
    app_mod.route_inference([{"role": "user", "content": "x"}], "", model="sealed")
    assert prov.seen == ["local-private"]
    triage.reset_session()


@pytest.fixture
def private_turn(monkeypatch, tmp_path):
    from wolfgang.plugins.guardian import triage
    from wolfgang.plugins.malgra import audit
    monkeypatch.setattr(triage, "active_private", lambda: True)
    monkeypatch.setattr(audit, "record_receipt", lambda *a, **k: None)
    monkeypatch.setattr(malgra, "cached_instance_pubkey", lambda host: "ab" * 32)
    malgra.reset_private_breach()
    yield
    malgra.reset_private_breach()


def _receipt_says(monkeypatch, route):
    monkeypatch.setattr(malgra, "verify_receipt", lambda raw, key, request=None: {"route": route, "policy": "allow"})


def test_only_the_signed_receipt_says_where_a_private_turn_went(private_turn, monkeypatch):
    # an unsigned X-Malgra-Guard header does not excuse a frontier receipt
    _receipt_says(monkeypatch, "frontier")
    malgra.record_response_headers({"X-Malgra-Receipt": "v1.x.y", "X-Malgra-Route": "guard",
                                    "X-Malgra-Guard": "private-answer; guard=g; model=m"}, host="a.example")
    assert malgra.private_breach("a.example") == "receipt"
    # the signed receipt decides; the plain header is not read beside it
    _receipt_says(monkeypatch, "local")
    malgra.record_response_headers({"X-Malgra-Receipt": "v1.x.y", "X-Malgra-Route": "frontier"}, host="b.example")
    assert malgra.private_breach("b.example") is None
    # without a verified receipt the header can only count against the gateway
    malgra.record_response_headers({"X-Malgra-Route": "frontier", "X-Malgra-Guard": "private-answer; guard=g"},
                                   host="c.example")
    assert malgra.private_breach("c.example") == "header"


def test_an_answer_by_an_operator_run_guard_left_the_premises_unless_chosen(private_turn, monkeypatch):
    _receipt_says(monkeypatch, "guard_hosted")
    malgra.record_response_headers({"X-Malgra-Receipt": "v1.x.y"}, host="d.example")
    assert malgra.private_breach("d.example") == "receipt"
    malgra.record_response_headers({"X-Malgra-Receipt": "v1.x.y"}, host="e.example", accept_hosted=True)
    assert malgra.private_breach("e.example") is None
    for route in ("guard", "local", "none"):
        _receipt_says(monkeypatch, route)
        malgra.record_response_headers({"X-Malgra-Receipt": "v1.x.y"}, host=f"{route}.example")
        assert malgra.private_breach(f"{route}.example") is None
    _receipt_says(monkeypatch, "somewhere-new")                          # a route this agent does not know
    malgra.record_response_headers({"X-Malgra-Receipt": "v1.x.y"}, host="f.example")
    assert malgra.private_breach("f.example") == "receipt"


# --- SMCP 4.0 key rotation -------------------------------------------------------------------------

ROT = json.loads((VEC / "key-rotation" / "expected.json").read_text())
ROT_DOC = json.loads((VEC / "key-rotation" / "instance-keys.json").read_text())


def _vector_key(label):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


@pytest.fixture
def smcp_home(tmp_path, monkeypatch):
    from wolfgang.plugins import smcp_native as sn
    monkeypatch.setattr(sn, "_wolfgang_home", lambda: tmp_path)
    return tmp_path


def _keys_document(monkeypatch, doc, asked):
    monkeypatch.setattr(requests, "get", lambda url, **kw: asked.append(url) or _Served(doc))


def test_smcp_follows_a_signed_rotation_from_the_pinned_key(smcp_home, monkeypatch):
    from wolfgang.plugins import smcp_native as sn
    from tests.test_smcp_v4 import _call, _serve
    first, third = ROT["keys"]["first"], ROT["keys"]["third"]
    current = _vector_key("oaa test vector: instance key 3")
    asked = []
    _keys_document(monkeypatch, ROT_DOC, asked)
    # configured pin to the first key: followed to the third, with a notice to update server_key
    client, r = _call(_serve(current), api_key="k", server_key=first)
    assert r == 5 and client._session.server_key == third
    assert asked and asked[-1].endswith("/v1/instance-keys") and asked[-1].startswith("http://127.0.0.1:")
    # several configured keys are accepted as they are (both keys during a rotation)
    asked.clear()
    _, r = _call(_serve(current), api_key="k", server_key=f"{first}, {third}")
    assert r == 5 and asked == []
    # an explicit key document is used when given
    _, r = _call(_serve(current), api_key="k", server_key=first, keys_url="https://keys.example/oaa.json")
    assert asked[-1] == "https://keys.example/oaa.json"


def test_smcp_moves_a_first_use_pin_along_a_rotation_and_refuses_an_impostor(smcp_home, monkeypatch):
    import socket
    from wolfgang.plugins import smcp_native as sn
    from tests.test_smcp_v4 import _call, _serve
    first, third, stranger = ROT["keys"]["first"], ROT["keys"]["third"], ROT["keys"]["stranger"]
    sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]; sock.close()
    host = f"127.0.0.1:{port}"
    sn._remember_server_key(host, first)
    _keys_document(monkeypatch, ROT_DOC, [])
    _, r = _call(_serve(_vector_key("oaa test vector: instance key 3")), port, api_key="k")
    assert r == 5 and sn._remembered_server_key(host) == third
    # an impostor with a key no signed rotation leads to is refused, and the pin stays
    with pytest.raises(RuntimeError, match="pinned"):
        _call(_serve(_vector_key("oaa test vector: not an instance key")), port, api_key="k")
    assert sn._remembered_server_key(host) == third
    # nor with a rotation it signed itself
    forged = [json.loads(l) for l in (VEC / "key-rotation" / "forged-rotation.jsonl").read_text().splitlines()][-1]
    _keys_document(monkeypatch, {"current": stranger, "rotations": [forged]}, [])
    with pytest.raises(RuntimeError, match="pinned"):
        _call(_serve(_vector_key("oaa test vector: not an instance key")), port, api_key="k")
    # a key document that cannot be read follows nothing
    monkeypatch.setattr(requests, "get", lambda url, **kw: _Served({}, status=404))
    sn._remember_server_key(host, first)
    with pytest.raises(RuntimeError, match="pinned"):
        _call(_serve(_vector_key("oaa test vector: instance key 3")), port, api_key="k")
    assert sn._remembered_server_key(host) == first


def test_smcp_key_document_of_several_instances():
    from wolfgang.plugins import smcp_native as sn
    first, third = ROT["keys"]["first"], ROT["keys"]["third"]
    import unittest.mock as um
    doc = {"instances": {"gw-a": {"current": "cd" * 32, "rotations": []}, "gw-b": ROT_DOC}}
    with um.patch.object(requests, "get", lambda url, **kw: _Served(doc)):
        assert sn.keys_after_rotation("wss://gw.example/smcp", [first], third)[-1] == third
        assert sn.keys_after_rotation("wss://gw.example/smcp", [first], "ef" * 32) == []
    assert sn._keys_document_url("wss://gw.example:8767/smcp") == "https://gw.example:8767/v1/instance-keys"
