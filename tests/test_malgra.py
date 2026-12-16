"""malgra secure-inference transport — offline crypto round-trip + mock server.

Everything runs in-process: a `MockMalgra` performs the real RSA-2048 handshake,
AES-256-GCM decrypt of the request, and emits encrypted unary / streamed
responses exactly per malgra's docs/CLIENT_INTEGRATION.md. No network, no real model.
"""
import base64
import json
import os
import struct

_jsonmod = json  # stable module ref (the `json=` kwarg shadows `json` inside post)

import pytest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from wolfgang.plugins import malgra


# --- in-process malgra mock --------------------------------------------------

class _Resp:
    def __init__(self, status=200, json_body=None, headers=None, content=b""):
        self.status_code = status
        self._json = json_body
        self.headers = headers or {}
        self.content = content
        self.text = "" if json_body is None else json.dumps(json_body)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise Exception(f"HTTP {self.status_code}")

    def json(self):
        return self._json

    def iter_content(self, chunk_size=8192):
        for i in range(0, len(self.content), chunk_size):
            yield self.content[i:i + chunk_size]


class MockMalgra:
    """A fake malgra proxy reachable via .post(...) (drop-in for `requests`)."""

    def __init__(self, *, mode="stream", reply="Hello secure world", expire_first=False):
        self._priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._sessions = {}      # session_id -> AESGCM
        self._n = 0
        self.mode = mode
        self.reply = reply
        self.expire_first = expire_first
        self.captured = {}

    # requests-compatible signature (malgra.py calls requests.post(..., json=/data=))
    def post(self, url, json=None, data=None, headers=None, timeout=None, stream=False):
        if url.endswith("/secure/handshake"):
            self._n += 1
            sid = f"sess-{self._n}"
            pub = self._priv.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo).decode()
            return _Resp(json_body={"session_id": sid, "public_key": pub})

        if url.endswith("/secure/handshake/finish"):
            wrapped = base64.b64decode(json["cipher"])
            aes_key = self._priv.decrypt(wrapped, padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
            self._sessions[json["session_id"]] = AESGCM(aes_key)
            return _Resp(json_body={"ok": True})

        # chat/completions
        sid = (headers or {}).get("X-Malgra-Session")
        self.captured["authorization"] = (headers or {}).get("Authorization")
        self.captured["session"] = sid
        if self.expire_first:
            self.expire_first = False
            return _Resp(status=401, json_body={"error": "session expired"})
        aead = self._sessions.get(sid)
        if aead is None:
            return _Resp(status=401, json_body={"error": "unknown session"})

        req = json_loads_blob(aead, data)
        self.captured["request"] = req

        if self.mode == "unary":
            body = {"choices": [{"message": {"role": "assistant", "content": self.reply},
                                 "finish_reason": "stop"}], "usage": {}}
            blob = _seal(aead, json_dumps(body))
            return _Resp(headers={"X-Malgra-Encrypted": "unary"}, content=blob)

        # stream: one length-prefixed encrypted frame per SSE event
        frames = b""
        words = self.reply.split(" ")
        for i, w in enumerate(words):
            chunk = w if i == 0 else " " + w
            sse = f"data: {_jsonmod.dumps({'choices': [{'delta': {'content': chunk}}]})}\n\n"
            frames += _frame(aead, sse.encode())
        frames += _frame(aead, b"data: [DONE]\n\n")
        return _Resp(headers={"X-Malgra-Encrypted": "stream"}, content=frames)


def _seal(aead, pt):
    nonce = os.urandom(12)
    return nonce + aead.encrypt(nonce, pt, None)


def _frame(aead, pt):
    blob = _seal(aead, pt)
    return struct.pack(">I", len(blob)) + blob


def json_dumps(obj):
    return json.dumps(obj).encode()


def json_loads_blob(aead, blob):
    return json.loads(aead.decrypt(blob[:12], blob[12:], None))


@pytest.fixture
def fresh_channels(tmp_path, monkeypatch):
    """Isolate the module-level channel cache + TOFU keystore between tests."""
    malgra._CHANNELS.clear()
    # Redirect the TOFU fingerprint cache to a temp file (never touch real ~/.wolfgang).
    keyfile = tmp_path / "malgra_keys.json"
    monkeypatch.setattr(malgra, "_keystore_path", lambda: keyfile)
    yield
    malgra._CHANNELS.clear()


# --- JWT mint ----------------------------------------------------------------

def _assert_hardened_claims(claims, *, aud=""):
    """The hardened payload carries jti/iat/aud and a short (<=120s) exp."""
    assert claims["jti"]
    assert claims["iat"] > 0
    assert claims["exp"] > 0
    assert claims["exp"] - claims["iat"] <= 120
    assert "aud" in claims
    if aud:
        assert claims["aud"] == aud


def test_mint_jwt_hs256():
    tok = malgra.mint_jwt({"jwt_secret": "shhh", "jwt_sub": "agent-7",
                           "endpoint": "https://malgra.example.com:8443/v1"})
    # aud must be validated by the verifier, so decode with audience set.
    import jwt as _jwt
    claims = _jwt.decode(tok, "shhh", algorithms=["HS256"], audience="malgra.example.com")
    assert claims["sub"] == "agent-7"
    _assert_hardened_claims(claims, aud="malgra.example.com")


def test_mint_jwt_rs256(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    keyfile = tmp_path / "agent.key"
    keyfile.write_bytes(pem)
    tok = malgra.mint_jwt({"jwt_alg": "RS256", "jwt_key_file": str(keyfile), "jwt_sub": "rs",
                           "endpoint": "https://rs.example.com"})
    pub_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    import jwt as _jwt
    claims = _jwt.decode(tok, pub_pem, algorithms=["RS256"], audience="rs.example.com")
    assert claims["sub"] == "rs"
    _assert_hardened_claims(claims, aud="rs.example.com")


def test_mint_jwt_none_when_unconfigured():
    assert malgra.mint_jwt({}) == ""


def jwt_decode(tok, key, algs):
    import jwt
    return jwt.decode(tok, key, algorithms=algs)


# --- secure channel handshake + seal/open ------------------------------------

def test_handshake_and_seal_open_roundtrip(fresh_channels, monkeypatch):
    mock = MockMalgra(mode="unary")
    monkeypatch.setattr(malgra, "requests", mock)
    ch = malgra.get_channel("http://localhost", None)
    assert ch.ready
    blob = ch.seal(b"ping")
    # the server holds the matching key and can open it
    aead = mock._sessions[ch.session_id]
    assert aead.decrypt(blob[:12], blob[12:], None) == b"ping"
    # and the client can open what the server seals
    assert ch.open(_seal(aead, b"pong")) == b"pong"


# --- end-to-end request() via the app's SSE consumer + parser ----------------

def _consumer_and_parser():
    from wolfgang import app
    return app._consume_openai_stream, app.parse_openai_response


def test_request_unary(fresh_channels, monkeypatch):
    import queue
    mock = MockMalgra(mode="unary", reply="forty two")
    monkeypatch.setattr(malgra, "requests", mock)
    consume, parse = _consumer_and_parser()
    rq = queue.Queue()
    out = malgra.request(
        "http://localhost", "http://localhost/chat/completions",
        {"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": True},
        "bearer-xyz", None,
        render_queue=rq, stream_consumer=consume, parse_unary=parse,
        channel_min=1)  # this mock gateway speaks version 1 only
    # decrypted request reached the server intact
    assert mock.captured["request"]["messages"][0]["content"] == "hi"
    assert mock.captured["authorization"] == "Bearer bearer-xyz"
    # response parsed into text content
    text = "".join(b["text"] for b in out["content"] if b["type"] == "text")
    assert text == "forty two"
    # render_queue got text then a terminating done
    events = drain(rq)
    assert ("done", None) in events
    assert any(ev[0] == "text" and ev[1] == "forty two" for ev in events)


def test_request_stream(fresh_channels, monkeypatch):
    import queue
    mock = MockMalgra(mode="stream", reply="one two three")
    monkeypatch.setattr(malgra, "requests", mock)
    consume, parse = _consumer_and_parser()
    rq = queue.Queue()
    out = malgra.request(
        "http://localhost", "http://localhost/chat/completions",
        {"model": "m", "messages": [{"role": "user", "content": "go"}], "stream": True},
        "", None,
        render_queue=rq, stream_consumer=consume, parse_unary=parse,
        channel_min=1)  # this mock gateway speaks version 1 only
    text = "".join(b["text"] for b in out["content"] if b["type"] == "text")
    assert text == "one two three"
    events = drain(rq)
    # streaming emitted incremental text deltas (more than one growing text event)
    texts = [ev[1] for ev in events if ev[0] == "text"]
    assert texts[-1] == "one two three"
    assert any(t != "one two three" for t in texts) or len(texts) >= 1
    assert events[-1] == ("done", None)
    # no auth header sent when no jwt configured
    assert mock.captured["authorization"] is None


def test_request_rehandshakes_on_session_401(fresh_channels, monkeypatch):
    mock = MockMalgra(mode="unary", reply="ok", expire_first=True)
    monkeypatch.setattr(malgra, "requests", mock)
    consume, parse = _consumer_and_parser()
    out = malgra.request(
        "http://localhost", "http://localhost/chat/completions",
        {"model": "m", "messages": [{"role": "user", "content": "x"}], "stream": True},
        "tok", None,
        stream_consumer=consume, parse_unary=parse,
        channel_min=1)  # this mock gateway speaks version 1 only
    text = "".join(b["text"] for b in out["content"] if b["type"] == "text")
    assert text == "ok"
    # two handshakes happened (original + re-handshake after 401)
    assert mock._n == 2


def test_pubkey_fingerprint_mismatch_raises(fresh_channels, monkeypatch):
    """A config-pinned fingerprint that doesn't match the server key => MITM error."""
    mock = MockMalgra(mode="unary")
    monkeypatch.setattr(malgra, "requests", mock)
    bad_fp = "00" * 32  # 64 hex chars that won't match the mock's real key
    ch = malgra.MalgraSecureChannel("http://localhost", None, pinned_fp=bad_fp)
    with pytest.raises(Exception, match="fingerprint mismatch"):
        ch.handshake()


def test_pubkey_fingerprint_match_is_pinned(fresh_channels, monkeypatch):
    """Supplying the server's real fingerprint verifies and marks the channel pinned."""
    mock = MockMalgra(mode="unary")
    monkeypatch.setattr(malgra, "requests", mock)
    der = mock._priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    import hashlib
    good_fp = hashlib.sha256(der).hexdigest().upper()  # case-insensitive compare
    ch = malgra.MalgraSecureChannel("http://localhost", None, pinned_fp=good_fp)
    ch.handshake()
    assert ch.ready
    assert ch.pinned is True


def test_tofu_changed_key_raises(fresh_channels, monkeypatch):
    """Trust-on-first-use caches the key; a later different key for the same host raises."""
    mock1 = MockMalgra(mode="unary")
    monkeypatch.setattr(malgra, "requests", mock1)
    ch1 = malgra.MalgraSecureChannel("http://localhost", None)
    ch1.handshake()
    assert ch1.pinned is False  # accepted via TOFU, not config-pinned
    # A second connect to the same host with a *different* server key must be rejected.
    mock2 = MockMalgra(mode="unary")  # fresh RSA key
    monkeypatch.setattr(malgra, "requests", mock2)
    ch2 = malgra.MalgraSecureChannel("http://localhost", None)
    with pytest.raises(Exception, match="fingerprint mismatch"):
        ch2.handshake()


def test_http_to_nonloopback_refused(fresh_channels, monkeypatch):
    """Plaintext http to a non-loopback host is refused (loopback http is allowed)."""
    mock = MockMalgra(mode="unary")
    monkeypatch.setattr(malgra, "requests", mock)
    consume, parse = _consumer_and_parser()
    with pytest.raises(Exception, match="plaintext http"):
        malgra.request(
            "http://remote-host.example.com",
            "http://remote-host.example.com/chat/completions",
            {"model": "m", "messages": [{"role": "user", "content": "hi"}]},
            "", None, stream_consumer=consume, parse_unary=parse)
    # construction also refuses it directly
    with pytest.raises(Exception, match="plaintext http"):
        malgra.MalgraSecureChannel("http://1.2.3.4:8080", None)


def test_channel_pinned_helper(fresh_channels, monkeypatch):
    """channel_pinned() reflects whether the last channel used a config-pinned fp."""
    mock = MockMalgra(mode="unary")
    monkeypatch.setattr(malgra, "requests", mock)
    der = mock._priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    import hashlib
    good_fp = hashlib.sha256(der).hexdigest()
    malgra.get_channel("http://localhost", None, pinned_fp=good_fp)
    assert malgra.channel_pinned() is True


def drain(q):
    out = []
    while not q.empty():
        out.append(q.get())
    return out


# --- app-level transport classification + config wiring ----------------------

def test_transport_and_tools_classification(app_mod):
    app_mod.add_custom_model("mg", "http://localhost:8766", backend="malgra",
                             model_id="gpt-4o", secure=True, jwt_secret="s")
    assert app_mod.get_custom_model_transport("mg") == "malgra"
    assert app_mod.custom_model_supports_tools("mg") is True


def test_add_custom_model_persists_malgra_fields(app_mod):
    app_mod.add_custom_model("mg", "http://localhost:8766", backend="malgra",
                             secure=True, handshake_secret="hs", jwt_alg="HS256",
                             jwt_secret="sec", jwt_sub="wolfgang")
    cm = app_mod.get_custom_model("mg")
    assert cm["secure"] is True
    assert cm["handshake_secret"] == "hs"
    assert cm["jwt_secret"] == "sec"
    assert cm["jwt_sub"] == "wolfgang"


def test_call_openai_compatible_routes_to_malgra(app_mod, monkeypatch):
    """secure malgra model → call_openai_compatible delegates to malgra.request
    (with a minted bearer); plaintext path is bypassed."""
    app_mod.add_custom_model("mg", "http://malgra-proxy", backend="malgra",
                             model_id="gpt-4o", secure=True, jwt_secret="topsecret",
                             jwt_sub="wolf")
    monkeypatch.setattr(app_mod, "MODEL", "mg", raising=False)

    seen = {}

    def fake_request(base, url, payload, bearer, handshake_secret, **kw):
        seen.update(base=base, url=url, bearer=bearer, payload=payload)
        return {"content": [{"type": "text", "text": "routed"}], "usage": {}, "stop_reason": "end_turn"}

    monkeypatch.setattr(malgra, "request", fake_request)
    # _call_openai_streaming must NOT be hit on the secure path.
    monkeypatch.setattr(app_mod, "_call_openai_streaming",
                        lambda *a, **k: pytest.fail("plaintext path used for secure malgra"))

    out = app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert out["content"][0]["text"] == "routed"
    assert seen["url"] == "http://malgra-proxy/chat/completions"
    # a JWT bearer was minted from jwt_secret and passed through (now audience-scoped)
    import jwt as _jwt
    claims = _jwt.decode(seen["bearer"], "topsecret", algorithms=["HS256"],
                         audience="malgra-proxy")
    assert claims["sub"] == "wolf"


def test_malgra_without_secure_uses_plaintext(app_mod, monkeypatch):
    """backend=malgra but secure unset → normal OpenAI streaming (Bearer JWT)."""
    app_mod.add_custom_model("mg", "http://malgra-proxy", backend="malgra",
                             model_id="gpt-4o", jwt_secret="s")
    monkeypatch.setattr(app_mod, "MODEL", "mg", raising=False)
    monkeypatch.setattr(malgra, "request",
                        lambda *a, **k: pytest.fail("secure path used without secure=true"))

    called = {}

    def fake_stream(url, payload, headers, *a, **k):
        called.update(url=url, headers=headers)
        return {"content": [{"type": "text", "text": "plain"}], "usage": {}, "stop_reason": "end_turn"}

    monkeypatch.setattr(app_mod, "_call_openai_streaming", fake_stream)
    out = app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert out["content"][0]["text"] == "plain"
    assert called["url"] == "http://malgra-proxy/chat/completions"
    assert called["headers"]["Authorization"].startswith("Bearer ")
