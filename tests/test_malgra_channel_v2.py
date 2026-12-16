"""The encrypted channel, version 2 (OAA specs/06 §5), against a gateway stand-in that is written
here from the specification, not from the client's code.

What version 2 promises and these tests hold it to:
- the pre-shared secret is proven, never sent;
- the gateway signs the session, and confirms the keys both sides derived;
- a request's answer opens only as the answer to that request;
- a stream's frames open only in their place, and a stream cut short is noticed;
- a gateway that spoke version 2 is not accepted with version 1 later (downgrade).
"""
import base64
import hashlib
import hmac
import json
import os
import struct
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from wolfgang.plugins import malgra

V2 = "oaa-channel-2"
V3 = "oaa-channel-3"
SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
SECRET = "pre-shared-and-never-sent"


class _Resp:
    def __init__(self, status=200, json_body=None, headers=None, content=b""):
        self.status_code, self._json, self.headers, self.content = status, json_body, headers or {}, content
        self.text = "" if json_body is None else json.dumps(json_body)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise Exception(f"HTTP {self.status_code}")

    def json(self):
        return self._json

    def iter_content(self, chunk_size=8192):
        for i in range(0, len(self.content), chunk_size):
            yield self.content[i:i + chunk_size]


class Gateway:
    """A version 2 gateway, from the specification. `tamper` makes it misbehave in one way."""

    def __init__(self, *, secret=SECRET, mode="unary", reply="forty two", tamper=None, versions=(1, 2)):
        self.instance = Ed25519PrivateKey.generate()
        self.instance_hex = self.instance.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        self.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.pem = self.rsa.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        self.secret, self.mode, self.reply, self.tamper, self.versions = secret, mode, reply, tamper, versions
        self.sessions, self.hellos, self.requests, self.used = {}, [], [], set()
        self.clear_headers, self.sealed_headers = [], []

    def post(self, url, json=None, data=None, headers=None, timeout=None, stream=False):
        if url.endswith("/secure/handshake"):
            return self._begin(json or {})
        if url.endswith("/secure/handshake/finish"):
            return self._finish(json)
        return self._serve(data, headers or {})

    def get(self, url, **kw):                       # no key rotations to offer
        return _Resp(status=404, json_body={})

    def _begin(self, body):
        self.hellos.append(body)
        sid = f"sess-{len(self.hellos)}"
        common = [v for v in (3, 2) if v in (body.get("versions") or []) and v in self.versions]
        if common:
            version = common[0]
            label = V3 if version == 3 else V2
            nonce, ts = body["client_nonce"], body["ts"]
            if self.secret:
                # the proof carries the label of the highest version the client offered
                want = hmac.new(self.secret.encode(), f"{label} handshake\n{nonce}\n{ts}".encode(), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(body.get("proof") or "", want) or nonce in self.used or abs(time.time() - ts) > 300:
                    return _Resp(status=401, json_body={"error": "bad handshake proof"})
                self.used.add(nonce)
            if version == 2:
                self.sessions[sid] = {"version": 2, "label": V2, "nonce": nonce, "hkey": self.pem}
                return _Resp(json_body={"session_id": sid, "public_key": self.pem, "version": 2,
                                        "server_sig": self.instance.sign(f"{V2}\n{sid}\n{self.pem}".encode()).hex(),
                                        "server_pubkey": self.instance_hex})
            kem = X25519PrivateKey.generate()
            kem_hex = kem.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
            self.sessions[sid] = {"version": 3, "label": V3, "nonce": nonce, "hkey": kem_hex, "kem": kem}
            signed_sid = "sess-other" if self.tamper == "v3_sig_other_session" else sid
            return _Resp(json_body={"session_id": sid, "kem_public_key": kem_hex, "version": 3,
                                    "server_sig": self.instance.sign(f"{V3}\n{signed_sid}\n{kem_hex}".encode()).hex(),
                                    "server_pubkey": self.instance_hex})
        if self.secret and body.get("secret") != self.secret:
            return _Resp(status=401, json_body={"error": "bad handshake secret"})
        self.sessions[sid] = {"version": 1}
        return _Resp(json_body={"session_id": sid, "public_key": self.pem,
                                "server_sig": self.instance.sign(self.pem.encode()).hex(),
                                "server_pubkey": self.instance_hex})

    def _finish(self, body):
        s = self.sessions[body["session_id"]]
        label = s.get("label", V2)
        transcript = f"{label}\n{body['session_id']}\n{s.get('nonce')}\n{s.get('hkey')}\n{self.instance_hex}".encode()
        if s["version"] == 3:
            # HPKE, info = the transcript; the X25519 key is used once
            ikm = SUITE.decrypt(base64.b64decode(body["cipher"]), s.pop("kem"), info=transcript)
            if len(ikm) != 32:
                return _Resp(status=400, json_body={"error": "secret must be 32 bytes"})
        else:
            ikm = self.rsa.decrypt(base64.b64decode(body["cipher"]), padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))[:32]
        if s["version"] == 1:
            s["key"] = AESGCM(ikm)
            return _Resp(json_body={"status": "ok"})
        salt = hashlib.sha256(transcript).digest()
        derive = lambda d: HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=f"{label} {d}".encode()).derive(ikm)
        k_c2s, k_s2c = derive("c2s"), derive("s2c")
        s["c2s"], s["s2c"] = AESGCM(k_c2s), AESGCM(k_s2c)
        confirm = hmac.new(k_s2c, f"{label} confirm".encode(), hashlib.sha256).hexdigest()
        if self.tamper == "confirm":
            confirm = "00" * 32
        return _Resp(json_body={"status": "ok", "confirm": confirm})

    def _seal(self, sid, req_nonce, index, last, pt):
        s = self.sessions[sid]
        nonce = os.urandom(12)
        aad = f"{s['label']}\n{sid}\ns2c\n".encode() + req_nonce + struct.pack(">I", index) + (b"\x01" if last else b"\x00")
        return nonce + s["s2c"].encrypt(nonce, pt, aad)

    def _serve(self, data, headers):
        sid = headers.get("X-Malgra-Session")
        s = self.sessions[sid]
        self.clear_headers.append(dict(headers))
        req_nonce = data[:12]
        if s["version"] == 1:
            self.requests.append(json.loads(s["key"].decrypt(data[:12], data[12:], None)))
            body = json.dumps({"choices": [{"message": {"role": "assistant", "content": self.reply},
                                            "finish_reason": "stop"}], "usage": {}}).encode()
            n = os.urandom(12)
            return _Resp(headers={"X-Malgra-Encrypted": "unary"}, content=n + s["key"].encrypt(n, body, None))
        inner = json.loads(s["c2s"].decrypt(data[:12], data[12:], f"{s['label']}\n{sid}\nc2s".encode()))
        if s["version"] == 3:
            # the sealed envelope: the request's credentials, then the body
            self.sealed_headers.append(inner["headers"])
            inner = json.loads(base64.b64decode(inner["body_b64"]))
        self.requests.append(inner)
        if self.tamper == "other_request":
            req_nonce = os.urandom(12)                     # the answer to some other request
        if self.mode == "unary":
            body = json.dumps({"choices": [{"message": {"role": "assistant", "content": self.reply},
                                            "finish_reason": "stop"}], "usage": {}}).encode()
            return _Resp(headers={"X-Malgra-Encrypted": "unary", "X-Malgra-Channel": str(s["version"])},
                         content=self._seal(sid, req_nonce, 0, True, body))
        chunks = []
        for i, w in enumerate(self.reply.split(" ")):
            sse = f"data: {json.dumps({'choices': [{'delta': {'content': w if i == 0 else ' ' + w}}]})}\n\n"
            chunks.append(sse.encode())
        chunks.append(b"data: [DONE]\n\n")
        frames = [self._seal(sid, req_nonce, i, False, c) for i, c in enumerate(chunks)]
        frames.append(self._seal(sid, req_nonce, len(chunks), True, b""))
        if self.tamper == "truncated":
            frames = frames[:2]                            # the connection "ended" early
        elif self.tamper == "no_last_frame":
            frames = frames[:-1]
        elif self.tamper == "reordered":
            frames[0], frames[1] = frames[1], frames[0]
        elif self.tamper == "dropped":
            del frames[1]
        return _Resp(headers={"X-Malgra-Encrypted": "stream", "X-Malgra-Channel": str(s["version"])},
                     content=b"".join(struct.pack(">I", len(f)) + f for f in frames))


@pytest.fixture
def channels(tmp_path, monkeypatch):
    malgra._CHANNELS.clear()
    monkeypatch.setattr(malgra, "_keystore_path", lambda: tmp_path / "malgra_keys.json")
    yield
    malgra._CHANNELS.clear()


def _ask(gw, monkeypatch, *, secret=SECRET, **kw):
    from wolfgang import app
    monkeypatch.setattr(malgra, "requests", gw)
    out = malgra.request("http://localhost", "http://localhost/chat/completions",
                         {"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": True},
                         "bearer", secret, stream_consumer=app._consume_openai_stream,
                         parse_unary=app.parse_openai_response, **kw)
    return "".join(b["text"] for b in out["content"] if b["type"] == "text")


def test_version_2_handshake_and_a_served_request(channels, monkeypatch):
    gw = Gateway()
    assert _ask(gw, monkeypatch) == "forty two"
    ch = malgra._CHANNELS["http://localhost"]
    assert ch.version == 2 and ch.server_authed and ch.instance_pubkey == gw.instance_hex
    hello = gw.hellos[0]
    # the secret is proven, not sent: nowhere in what went over the wire
    assert "secret" not in hello and SECRET not in json.dumps(hello)
    assert len(hello["client_nonce"]) == 32 and abs(hello["ts"] - time.time()) < 5
    assert gw.requests[0]["messages"][0]["content"] == "hi"
    # remembered: this gateway speaks version 2
    assert malgra._load_keystore()["channel:localhost"] == "2"


def test_version_2_stream(channels, monkeypatch):
    gw = Gateway(mode="stream", reply="one two three")
    assert _ask(gw, monkeypatch) == "one two three"


@pytest.mark.parametrize("tamper,what", [
    ("truncated", "cut short"),
    ("no_last_frame", "cut short"),
    ("reordered", "not in its place"),
    ("dropped", "not in its place"),
])
def test_a_stream_that_was_cut_or_rearranged_is_not_an_answer(channels, monkeypatch, tamper, what):
    gw = Gateway(mode="stream", reply="one two three four", tamper=tamper)
    with pytest.raises(malgra.ChannelError, match=what):
        _ask(gw, monkeypatch)


def test_an_answer_to_another_request_is_refused(channels, monkeypatch):
    gw = Gateway(tamper="other_request")
    with pytest.raises(malgra.ChannelError, match="not the answer to this request"):
        _ask(gw, monkeypatch)
    malgra._CHANNELS.clear()
    gw.mode = "stream"
    with pytest.raises(malgra.ChannelError, match="not in its place"):
        _ask(gw, monkeypatch)


def test_keys_must_be_confirmed(channels, monkeypatch):
    gw = Gateway(tamper="confirm")
    with pytest.raises(malgra.ChannelError, match="did not confirm"):
        _ask(gw, monkeypatch)
    assert gw.requests == [], "nothing is sent over a channel whose keys were not confirmed"


def test_a_wrong_secret_is_refused_without_ever_being_sent_in_version_2(channels, monkeypatch):
    gw = Gateway(versions=(2,))
    monkeypatch.setattr(malgra.MalgraSecureChannel, "_needs_v2", lambda self: True)
    with pytest.raises(Exception, match="401"):
        _ask(gw, monkeypatch, secret="not-the-secret")
    assert all("secret" not in h for h in gw.hellos)


def test_a_version_1_gateway_is_refused_unless_allowed(channels, monkeypatch):
    """By default (channel_min 2) a gateway that speaks only version 1 is refused, and the
    handshake secret is never sent in version 1's form."""
    gw = Gateway(versions=(1,), secret=None)
    with pytest.raises(malgra.ChannelError):
        _ask(gw, monkeypatch, secret=None)
    assert gw.requests == []
    malgra._CHANNELS.clear()


def test_a_version_1_gateway_is_still_served_when_allowed(channels, monkeypatch):
    gw = Gateway(versions=(1,))                     # knows nothing of "versions"
    assert _ask(gw, monkeypatch, channel_min=1) == "forty two"
    assert malgra._CHANNELS["http://localhost"].version == 1
    # it refused the hellos it did not understand (no secret in them: version 3, then 2 for a
    # version 2 gateway), then got the secret its own way
    assert [("secret" in h) for h in gw.hellos] == [False, False, True]
    assert "channel:localhost" not in malgra._load_keystore()


def test_no_downgrade_once_a_gateway_spoke_version_2(channels, monkeypatch):
    assert _ask(Gateway(), monkeypatch) == "forty two"
    malgra._CHANNELS.clear()
    old = Gateway(versions=(1,))                    # the same host now answers version 1 only
    with pytest.raises(Exception) as e:
        _ask(old, monkeypatch)
    assert old.requests == [] and all("secret" not in h for h in old.hellos), "and the secret was not handed over"
    assert "401" in str(e.value) or "downgrade" in str(e.value)
    # without a secret the old gateway answers the hello with version 1: named for what it is
    malgra._CHANNELS.clear()
    with pytest.raises(malgra.ChannelError, match="downgrade"):
        _ask(Gateway(versions=(1,), secret=None), monkeypatch, secret=None)


def test_version_2_can_be_required_by_configuration(channels, monkeypatch):
    with pytest.raises(malgra.ChannelError, match="downgrade"):
        _ask(Gateway(versions=(1,), secret=None), monkeypatch, secret=None, channel_min=2)
    malgra._CHANNELS.clear()
    assert _ask(Gateway(secret=None), monkeypatch, secret=None, channel_min=2) == "forty two"


def test_the_signature_must_be_for_this_session(channels, monkeypatch):
    """A version 1 signature (over the RSA key alone) is not a version 2 signature: a handshake
    answer replayed from another session, or stripped down, does not pass."""
    gw = Gateway()
    real_begin = gw._begin

    def stripped(body):
        r = real_begin(body)
        j = r.json()
        j["server_sig"] = gw.instance.sign(gw.pem.encode()).hex()      # what version 1 would sign
        return _Resp(json_body=j)

    gw._begin = stripped
    with pytest.raises(Exception):
        _ask(gw, monkeypatch)
    assert gw.requests == []


def test_channel_v2_reproduces_the_oaa_vector(channels):
    """The handshake values and every sealed message of OAA's channel-v2 vector, byte for byte."""
    from pathlib import Path
    v = json.loads((Path(__file__).parent / "data" / "oaa" / "channel-v2.json").read_text())
    h = v["handshake"]
    assert malgra.channel_v2_proof(h["pre_shared_secret"], h["client_nonce"], h["ts"]) == h["proof"]
    k_c2s, k_s2c, confirm = malgra.channel_v2_keys(bytes.fromhex(h["wrapped_secret_bytes_hex"]), h["session_id"],
                                                    h["client_nonce"], h["public_key"], h["server_pubkey"])
    assert (k_c2s.hex(), k_s2c.hex(), confirm) == (h["k_c2s_hex"], h["k_s2c_hex"], h["confirm"])
    # the client's own sealing and opening, with those keys
    ch = malgra.MalgraSecureChannel("http://localhost")
    ch.session_id, ch.version, ch._c2s, ch._s2c = h["session_id"], 2, AESGCM(k_c2s), AESGCM(k_s2c)
    req_nonce = bytes.fromhex(v["request"]["nonce_hex"])
    sealed, nonce = ch.seal_request(v["request"]["plaintext"].encode())
    assert AESGCM(k_c2s).decrypt(sealed[:12], sealed[12:], v["request"]["aad"].encode()).decode() == v["request"]["plaintext"]
    assert sealed[:12] == nonce
    for f in [v["unary_response"]] + v["stream_response"]:
        got = ch.open_response(bytes.fromhex(f["sealed_hex"]), req_nonce, f["index"], f["last"])
        assert got.decode() == f["plaintext"]
    with pytest.raises(Exception):
        ch.open_response(bytes.fromhex(v["stream_response"][1]["sealed_hex"]), req_nonce, 0, False)
