"""Hosted malgra gateway: API-key bearer with a separate attestation key, and the
gateway governance headers read on the PLAINTEXT (HTTPS-through-a-reverse-proxy) path.

Fully offline: a fake `requests` captures the outgoing request and replays a canned
SSE stream with governance headers; receipts are signed with a throwaway ed25519 key.
"""
import base64
import json

import jwt as pyjwt
import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wolfgang.plugins import malgra
from tests.test_malgra import MockMalgra, _consumer_and_parser

API_KEY = "gw-live-0123456789"


# --- helpers -----------------------------------------------------------------

def _rsa_keypair(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    keyfile = tmp_path / "agent.key"
    keyfile.write_bytes(pem)
    pub_pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
    return str(keyfile), pub_pem


def _instance_key():
    sk = Ed25519PrivateKey.generate()
    pub_hex = sk.public_key().public_bytes(serialization.Encoding.Raw,
                                           serialization.PublicFormat.Raw).hex()
    return sk, pub_hex


def _receipt(sk, facts: dict) -> str:
    canon = malgra.canonical_json(facts).encode("utf-8")
    b64 = base64.urlsafe_b64encode(canon).decode().rstrip("=")
    return f"v1.{b64}.{sk.sign(canon).hex()}"


class _StreamResp:
    """A plaintext streaming 200 with governance headers and a canned SSE body."""

    def __init__(self, headers: dict, words=("hello", "gateway")):
        self.status_code = 200
        self.headers = dict(headers)
        self.text = ""
        self._words = list(words)

    def iter_lines(self):
        for i, w in enumerate(self._words):
            chunk = w if i == 0 else " " + w
            yield f"data: {json.dumps({'choices': [{'delta': {'content': chunk}}]})}".encode()
            yield b""
        yield b"data: [DONE]"


class FakeRequests:
    """Drop-in for `app.requests` on the plaintext path: records the request, replays a stream."""

    def __init__(self, resp_headers=None):
        self.resp_headers = resp_headers or {}
        self.captured = {}

    def post(self, url, json=None, headers=None, stream=False, timeout=None, **kw):
        self.captured.update(url=url, payload=json, headers=dict(headers or {}))
        hdrs = self.resp_headers(json) if callable(self.resp_headers) else self.resp_headers
        return _StreamResp(hdrs)


def _bound(facts: dict, payload) -> dict:
    """The receipt facts a gateway signs for this request body (OAA specs/03 §1 request_sha256)."""
    return dict(facts, request_sha256=malgra.prompt_sha256(payload))


@pytest.fixture
def clean_state(tmp_path, monkeypatch):
    """Isolate the module-level 'last gateway info' + TOFU keystore between tests."""
    monkeypatch.setattr(malgra, "_keystore_path", lambda: tmp_path / "malgra_keys.json")
    malgra._CHANNELS.clear()
    for name in ("_LAST_PII", "_LAST_ROUTE", "_LAST_RECEIPT", "_LAST_RECEIPT_RAW",
                 "_LAST_SANDBOX", "_LAST_PROFILE", "_LAST_TENANT"):
        monkeypatch.setattr(malgra, name, None)
    monkeypatch.setattr(malgra, "_warned_unverified_receipt", set())
    yield
    malgra._CHANNELS.clear()


def _text(out) -> str:
    return "".join(b["text"] for b in out["content"] if b["type"] == "text")


# --- A. bearer precedence ----------------------------------------------------

def test_resolve_bearer_precedence(tmp_path):
    keyfile, _ = _rsa_keypair(tmp_path)
    cm = {"endpoint": "https://gw.example.com", "jwt_key_file": keyfile, "jwt_sub": "agent-1"}
    assert malgra.resolve_bearer(dict(cm, api_key=API_KEY)) == API_KEY
    assert malgra.uses_api_key(dict(cm, api_key=API_KEY)) is True
    # no api_key -> the minted identity JWT (unchanged behaviour)
    tok = malgra.resolve_bearer(cm)
    assert tok and tok != API_KEY and tok.count(".") == 2
    assert malgra.uses_api_key(cm) is False
    assert malgra.resolve_bearer({"endpoint": "https://gw.example.com"}) == ""


def test_api_key_bearer_with_rs256_attestation_plaintext(app_mod, monkeypatch, tmp_path, clean_state):
    """api_key set: Authorization is the API key; X-Malgra-Attestation is an RS256 JWT
    signed with jwt_key_file whose sub is jwt_sub and whose prompt_sha256 binds the body."""
    keyfile, pub_pem = _rsa_keypair(tmp_path)
    app_mod.add_custom_model("gw", "https://gw.example.com", backend="malgra",
                             model_id="coder", api_key=API_KEY, jwt_alg="RS256",
                             jwt_key_file=keyfile, jwt_sub="wolfgang-1")
    monkeypatch.setattr(app_mod, "MODEL", "gw", raising=False)
    fake = FakeRequests()
    monkeypatch.setattr(app_mod, "requests", fake)

    out = app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert _text(out) == "hello gateway"
    assert fake.captured["url"] == "https://gw.example.com/chat/completions"
    hdrs = fake.captured["headers"]
    assert hdrs["Authorization"] == f"Bearer {API_KEY}"

    att = hdrs["X-Malgra-Attestation"]
    assert att != API_KEY and not att.startswith("Bearer")
    claims = pyjwt.decode(att, pub_pem, algorithms=["RS256"], audience="gw.example.com")
    assert claims["sub"] == "wolfgang-1"
    assert claims["aud"] == "gw.example.com"
    assert claims["prompt_sha256"] == malgra.prompt_sha256(fake.captured["payload"])
    assert claims["jti"] and claims["exp"] - claims["iat"] <= 120
    assert "checks" in claims and "spans" in claims and "mcp" in claims and "env" in claims


def test_api_key_bearer_with_hs256_attestation_secure_channel(app_mod, monkeypatch, clean_state):
    """Same precedence on the encrypted channel: bearer = api_key, attestation signed with jwt_secret."""
    app_mod.add_custom_model("gw", "https://gw.example.com", backend="malgra",
                             model_id="coder", secure=True, api_key=API_KEY,
                             jwt_secret="a-32-byte-or-longer-shared-secret!!", jwt_sub="wolf")
    monkeypatch.setattr(app_mod, "MODEL", "gw", raising=False)
    seen = {}

    def fake_request(base, url, payload, bearer, handshake_secret, **kw):
        seen.update(bearer=bearer, payload=payload, attestation=kw.get("attestation"))
        return {"content": [{"type": "text", "text": "ok"}], "usage": {}, "stop_reason": "end_turn"}

    monkeypatch.setattr(malgra, "request", fake_request)
    monkeypatch.setattr(app_mod, "_call_openai_streaming",
                        lambda *a, **k: pytest.fail("plaintext path used for secure malgra"))
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert seen["bearer"] == API_KEY
    claims = pyjwt.decode(seen["attestation"], "a-32-byte-or-longer-shared-secret!!",
                          algorithms=["HS256"], audience="gw.example.com")
    assert claims["sub"] == "wolf"
    assert claims["prompt_sha256"] == malgra.prompt_sha256(seen["payload"])


def test_api_key_secret_ref_resolves_from_env(app_mod, monkeypatch, tmp_path, clean_state):
    """`api_key = "${secret:NAME}"` resolves like any other field (env-first) before use."""
    keyfile, _ = _rsa_keypair(tmp_path)
    monkeypatch.setenv("GW_TEST_KEY", "env-resolved-key")
    app_mod.add_custom_model("gw", "https://gw.example.com", backend="malgra", model_id="c",
                             api_key="${secret:GW_TEST_KEY}", jwt_key_file=keyfile, jwt_sub="w")
    monkeypatch.setattr(app_mod, "MODEL", "gw", raising=False)
    fake = FakeRequests()
    monkeypatch.setattr(app_mod, "requests", fake)
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert fake.captured["headers"]["Authorization"] == "Bearer env-resolved-key"
    # the config on disk keeps the reference, never the resolved key
    assert "env-resolved-key" not in (tmp_path / "config.toml").read_text()


def test_without_api_key_bearer_is_jwt(app_mod, monkeypatch, tmp_path, clean_state):
    """No api_key: the bearer is the minted identity JWT (unchanged), attestation still signed."""
    keyfile, pub_pem = _rsa_keypair(tmp_path)
    app_mod.add_custom_model("gw", "https://gw.example.com", backend="malgra", model_id="c",
                             jwt_alg="RS256", jwt_key_file=keyfile, jwt_sub="agent-x")
    monkeypatch.setattr(app_mod, "MODEL", "gw", raising=False)
    fake = FakeRequests()
    monkeypatch.setattr(app_mod, "requests", fake)
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    hdrs = fake.captured["headers"]
    bearer = hdrs["Authorization"].removeprefix("Bearer ")
    claims = pyjwt.decode(bearer, pub_pem, algorithms=["RS256"], audience="gw.example.com")
    assert claims["sub"] == "agent-x" and "prompt_sha256" not in claims
    att = pyjwt.decode(hdrs["X-Malgra-Attestation"], pub_pem, algorithms=["RS256"],
                       audience="gw.example.com")
    assert att["prompt_sha256"] == malgra.prompt_sha256(fake.captured["payload"])
    assert att["sub"] == "agent-x"
    assert bearer != hdrs["X-Malgra-Attestation"]


# --- B. gateway headers on the plaintext path --------------------------------

def _facts(**over):
    base = {"ts": 1700000000, "instance": "gw-1", "ver": "1.6.0", "agent": "wolfgang-1",
            "route": "local", "pii": "tokenize; redactions=2; kinds=EMAIL,PHONE",
            "sandbox": "dev-tight", "policy": "allow", "config_hash": "abc", "ledger_seq": 42,
            "profile": "governed"}
    base.update(over)
    return base


def test_plaintext_headers_populate_gateway_info_pinned(app_mod, monkeypatch, tmp_path, clean_state):
    """Plaintext streaming response headers feed the same state as the encrypted path, and a
    receipt signed by the config-pinned instance key verifies."""
    keyfile, _ = _rsa_keypair(tmp_path)
    sk, pub_hex = _instance_key()
    facts = _facts()
    app_mod.add_custom_model("gw", "https://gw.example.com", backend="malgra", model_id="c",
                             api_key=API_KEY, jwt_key_file=keyfile, jwt_sub="wolfgang-1",
                             malgra_instance_pubkey=pub_hex.upper())
    monkeypatch.setattr(app_mod, "MODEL", "gw", raising=False)
    fake = FakeRequests(lambda payload: {
        "X-Malgra-PII": facts["pii"],
        "X-Malgra-Route": "local",
        "X-Malgra-Sandbox": "dev-tight",
        "X-Malgra-Profile": "governed",
        "X-Malgra-Tenant": "42",
        "X-Malgra-Receipt": _receipt(sk, _bound(facts, payload)),
    })
    monkeypatch.setattr(app_mod, "requests", fake)

    out = app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert _text(out) == "hello gateway"
    facts = _bound(facts, fake.captured["payload"])

    assert malgra.last_pii() == facts["pii"] and malgra.last_pii_count() == 2
    assert malgra.last_route() == "local"
    assert malgra.last_sandbox() == "dev-tight"
    assert malgra.last_profile() == "governed"
    assert malgra.last_tenant() == "42"
    assert malgra.last_receipt() == facts
    info = app_mod.get_gateway_info()
    assert info["receipt_verified"] is True
    assert info["receipt"]["ledger_seq"] == 42 and info["tenant"] == "42"
    assert info["sandbox"] == "dev-tight" and info["profile"] == "governed"
    assert app_mod.get_pii_status() == (2, facts["pii"]) and app_mod.get_route_status() == "local"


def test_plaintext_receipt_wrong_key_not_verified(app_mod, monkeypatch, tmp_path, clean_state):
    """A receipt signed by a different key than the pinned one is kept raw but NOT verified."""
    keyfile, _ = _rsa_keypair(tmp_path)
    sk, _ = _instance_key()
    _, other_hex = _instance_key()
    app_mod.add_custom_model("gw", "https://gw.example.com", backend="malgra", model_id="c",
                             api_key=API_KEY, jwt_key_file=keyfile,
                             malgra_instance_pubkey=other_hex)
    monkeypatch.setattr(app_mod, "MODEL", "gw", raising=False)
    rcpt = _receipt(sk, _facts())
    fake = FakeRequests({"X-Malgra-Route": "frontier", "X-Malgra-Receipt": rcpt})
    monkeypatch.setattr(app_mod, "requests", fake)
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert malgra.last_route() == "frontier"
    assert malgra.last_receipt() is None
    info = malgra.last_gateway_info()
    assert info["receipt_verified"] is False and info["receipt_raw"] == rcpt
    assert info["sandbox"] is None and info["profile"] is None and info["tenant"] is None


def test_plaintext_receipt_uses_cached_tofu_instance_key(app_mod, monkeypatch, tmp_path, clean_state):
    """Without a config pin, the instance key cached on first use (from an earlier
    encrypted-channel handshake) verifies plaintext receipts — same TOFU semantics."""
    keyfile, _ = _rsa_keypair(tmp_path)
    sk, pub_hex = _instance_key()
    facts = _facts(route="frontier")
    app_mod.add_custom_model("gw", "https://gw.example.com", backend="malgra", model_id="c",
                             api_key=API_KEY, jwt_key_file=keyfile)
    monkeypatch.setattr(app_mod, "MODEL", "gw", raising=False)
    fake = FakeRequests(lambda payload: {"X-Malgra-Route": "frontier",
                                         "X-Malgra-Receipt": _receipt(sk, _bound(facts, payload))})
    monkeypatch.setattr(app_mod, "requests", fake)

    # no key known at all -> unverified
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert malgra.last_receipt() is None
    assert malgra.cached_instance_pubkey("gw.example.com") is None

    # a prior secure handshake pinned the instance key on first use for this host
    malgra._save_keystore({"instance:gw.example.com": pub_hex})
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert malgra.last_receipt() == _bound(facts, fake.captured["payload"])
    assert malgra.last_gateway_info()["receipt_verified"] is True


def test_plaintext_receipt_must_be_bound_to_the_request_sent(app_mod, monkeypatch, tmp_path, clean_state):
    """OAA specs/03 §2 step 4 on the plain HTTPS path too: the agent holds the request, so a receipt
    verifies only when its request_sha256 is that request's. One for another request, or one that
    names no request, is kept raw but not verified."""
    keyfile, _ = _rsa_keypair(tmp_path)
    sk, pub_hex = _instance_key()
    app_mod.add_custom_model("gw", "https://gw.example.com", backend="malgra", model_id="c",
                             api_key=API_KEY, jwt_key_file=keyfile, malgra_instance_pubkey=pub_hex)
    monkeypatch.setattr(app_mod, "MODEL", "gw", raising=False)
    other = {"model": "c", "messages": [{"role": "user", "content": "something else"}]}
    for facts in (_facts(request_sha256=malgra.prompt_sha256(other)), _facts()):
        monkeypatch.setattr(app_mod, "requests", FakeRequests({"X-Malgra-Receipt": _receipt(sk, facts)}))
        app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
        assert malgra.last_receipt() is None
        assert malgra.last_gateway_info()["receipt_raw"]
    fake = FakeRequests(lambda payload: {"X-Malgra-Receipt": _receipt(sk, _bound(_facts(), payload))})
    monkeypatch.setattr(app_mod, "requests", fake)
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert malgra.last_receipt()["request_sha256"] == malgra.prompt_sha256(fake.captured["payload"])


def test_plaintext_state_resets_between_responses(app_mod, monkeypatch, tmp_path, clean_state):
    """A later response without governance headers clears the previous badges."""
    keyfile, _ = _rsa_keypair(tmp_path)
    app_mod.add_custom_model("gw", "https://gw.example.com", backend="malgra", model_id="c",
                             api_key=API_KEY, jwt_key_file=keyfile)
    monkeypatch.setattr(app_mod, "MODEL", "gw", raising=False)
    monkeypatch.setattr(app_mod, "requests", FakeRequests({"X-Malgra-Tenant": "7",
                                                           "X-Malgra-Profile": "governed"}))
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert malgra.last_tenant() == "7" and malgra.last_profile() == "governed"
    monkeypatch.setattr(app_mod, "requests", FakeRequests({}))
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert malgra.last_tenant() is None and malgra.last_profile() is None


def test_secure_channel_reads_new_headers_too(monkeypatch, clean_state):
    """The encrypted channel captures sandbox/profile/tenant alongside PII/route/receipt."""
    class MockWithHeaders(MockMalgra):
        def post(self, url, **kw):
            r = super().post(url, **kw)
            if "chat/completions" in url and r.status_code == 200:
                r.headers.update({"X-Malgra-PII": "tokenize; redactions=1; kinds=EMAIL",
                                  "X-Malgra-Route": "local", "X-Malgra-Sandbox": "none",
                                  "X-Malgra-Profile": "governed", "X-Malgra-Tenant": "t-9"})
            return r

    mock = MockWithHeaders(mode="unary", reply="ok")
    monkeypatch.setattr(malgra, "requests", mock)
    consume, parse = _consumer_and_parser()
    out = malgra.request("http://localhost", "http://localhost/chat/completions",
                         {"model": "m", "messages": [{"role": "user", "content": "x"}]},
                         API_KEY, None, stream_consumer=consume, parse_unary=parse,
                         channel_min=1)  # the mock speaks version 1 only
    assert _text(out) == "ok"
    assert mock.captured["authorization"] == f"Bearer {API_KEY}"
    info = malgra.last_gateway_info()
    assert info["pii"].endswith("kinds=EMAIL") and info["route"] == "local"
    assert info["sandbox"] == "none" and info["profile"] == "governed" and info["tenant"] == "t-9"
    assert info["receipt"] is None and info["receipt_verified"] is False


def test_on_response_hook_fires_before_body_is_consumed(app_mod, monkeypatch):
    """The plaintext stream calls on_response once the 200 has started, before iter_lines."""
    order = []

    class _R(_StreamResp):
        def iter_lines(self):
            order.append("body")
            yield from super().iter_lines()

    class _Req:
        def post(self, *a, **k):
            return _R({"X-Malgra-Route": "local"})

    monkeypatch.setattr(app_mod, "requests", _Req())
    out = app_mod._call_openai_streaming("https://gw.example.com/chat/completions", {}, {},
                                         on_response=lambda r: order.append(("hdr", r.headers["X-Malgra-Route"])))
    assert _text(out) == "hello gateway"
    assert order[0] == ("hdr", "local") and order[1] == "body"
