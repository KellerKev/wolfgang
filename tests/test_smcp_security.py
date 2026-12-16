"""Client-side hardening for the native SMCP client (offline, no real sockets).

Two safe, unilateral client changes are covered here:

  1. Inbound replay protection — the client Fernet-decrypts server messages with a
     `ttl=`, so a stale/replayed token (Fernet embeds a signed timestamp) is rejected
     with a clear error instead of being accepted.
  2. Plaintext-warning — connecting over `ws://` to a *remote* host logs a loud
     WARNING (loopback ws:// and wss:// stay silent). It never blocks.

Neither test touches a real socket: we exercise `_decrypt` and the URL-scheme helper
directly. The wire protocol (framing, HMAC input, Fernet salt/iterations) is unchanged.
"""
import json
import time

import pytest

from wolfgang.plugins import smcp_native as sn
from wolfgang.plugins import smcp_transport as st

pytestmark = pytest.mark.skipif(not sn.HAS_SMCP, reason="websockets/cryptography absent")


SECRET = "my_secret_key_2024"


def _encrypted_envelope_at(fernet, payload: dict, *, age_seconds: int) -> dict:
    """An `encrypted` server envelope whose Fernet token is `age_seconds` old."""
    issued = int(time.time()) - age_seconds
    token = fernet.encrypt_at_time(json.dumps(payload).encode(), issued).decode()
    return {"id": "x", "type": "auth", "timestamp": float(issued),
            "payload": {"encrypted_data": token}, "encrypted": True}


# --- 1) replay / stale-token protection on inbound decrypt -------------------

def test_fresh_token_decrypts():
    f = sn._derive_keys(SECRET)[0]
    env = _encrypted_envelope_at(f, {"status": "success"}, age_seconds=0)
    assert sn._decrypt(f, env, ttl=120) == {"status": "success"}


def test_old_token_rejected_by_decrypt():
    f = sn._derive_keys(SECRET)[0]
    env = _encrypted_envelope_at(f, {"status": "success"}, age_seconds=600)
    with pytest.raises(sn.InvalidToken):
        sn._decrypt(f, env, ttl=120)


def test_ttl_none_disables_check():
    f = sn._derive_keys(SECRET)[0]
    env = _encrypted_envelope_at(f, {"status": "success"}, age_seconds=600)
    assert sn._decrypt(f, env, ttl=None) == {"status": "success"}


def test_client_decrypt_surfaces_clear_error_on_stale_token():
    """The client wrapper turns an expired token into a clear RuntimeError (no crash)."""
    cfg = sn.SMCPConfig()
    cfg.message_ttl = 120
    client = sn.SMCPClient(cfg)
    client._fernet = sn._derive_keys(SECRET)[0]
    env = _encrypted_envelope_at(client._fernet, {"status": "success"}, age_seconds=600)
    with pytest.raises(RuntimeError) as ei:
        client._decrypt(env)
    msg = str(ei.value).lower()
    assert "expired" in msg or "replay" in msg
    assert "ttl=120" in str(ei.value)


def test_config_default_ttl_is_120():
    assert sn.SMCPConfig().message_ttl == 120
    assert sn.DEFAULT_MESSAGE_TTL == 120


def test_config_ttl_override_is_used_by_client():
    cfg = sn.SMCPConfig()
    cfg.message_ttl = 5
    client = sn.SMCPClient(cfg)
    client._fernet = sn._derive_keys(SECRET)[0]
    # 60s old token is fine under the default 120 but stale under the 5s override
    env = _encrypted_envelope_at(client._fernet, {"ok": True}, age_seconds=60)
    with pytest.raises(RuntimeError):
        client._decrypt(env)


# --- 2) plaintext ws:// to a remote host warns (never blocks) ----------------

def test_remote_ws_warns(caplog):
    with caplog.at_level("WARNING", logger="wolfgang"):
        warned = sn._warn_if_plaintext_remote("ws://example.com:8767/path")
    assert warned is True
    assert any("PLAINTEXT" in r.message for r in caplog.records)


def test_loopback_ws_does_not_warn(caplog):
    with caplog.at_level("WARNING", logger="wolfgang"):
        for url in ("ws://localhost:8767", "ws://127.0.0.1:8767", "ws://[::1]:8767"):
            assert sn._warn_if_plaintext_remote(url) is False
    assert not caplog.records


def test_remote_wss_does_not_warn(caplog):
    with caplog.at_level("WARNING", logger="wolfgang"):
        assert sn._warn_if_plaintext_remote("wss://example.com:8767") is False
    assert not caplog.records


def test_is_loopback_host_helper():
    for h in ("localhost", "127.0.0.1", "127.0.0.5", "::1", "[::1]", ""):
        assert sn._is_loopback_host(h) is True
    for h in ("example.com", "10.0.0.5", "192.168.1.10"):
        assert sn._is_loopback_host(h) is False


# --- 3) transport threads message_ttl through SMCPConfig ----------------------

def test_transport_threads_message_ttl():
    from types import SimpleNamespace
    server = SimpleNamespace(url="ws://localhost:8767", secret_key="s", api_key="k",
                             message_ttl=42)
    cfg = st._build_config(sn.SMCPConfig, server)
    assert cfg.message_ttl == 42


def test_transport_message_ttl_from_xaa_block():
    from types import SimpleNamespace
    server = SimpleNamespace(url="ws://localhost:8767", secret_key="s", api_key="k",
                             xaa={"message_ttl": 7})
    cfg = st._build_config(sn.SMCPConfig, server)
    assert cfg.message_ttl == 7


def test_transport_default_message_ttl_when_unset():
    from types import SimpleNamespace
    server = SimpleNamespace(url="ws://localhost:8767", secret_key="s", api_key="k")
    cfg = st._build_config(sn.SMCPConfig, server)
    assert cfg.message_ttl == 120


def test_v3_interop_vector_matches_rust():
    """v3 key derivation + signature MUST match the malgra-tunnel Rust vector byte-for-byte,
    or wolfgang can no longer talk to malgra. See OAA vectors/smcp-v3.json."""
    f, mac = sn._derive_keys("interop-secret-value-32-bytes-xx", "interop-salt")
    sig = sn._sign(mac, "fixedid", "auth", "1700000000.0", sn._canonical({"x": 1}))
    assert sig == "661c3041e7cc52690927113ca9bc39c08899613f94e7d770addecd349374f8ca"


def test_canonical_keeps_non_ascii_raw():
    """specs/00 §3: canonical JSON keeps non-ASCII raw, as malgra's serde_json does."""
    assert sn._canonical({"client_id": "Müller"}) == '{"client_id":"Müller"}'
    assert sn._canonical({"client_id": "Müller"}, ascii_escape=True) == '{"client_id":"M\\u00fcller"}'


def test_verify_accepts_raw_and_escaped_non_ascii_signatures():
    """Outbound envelopes are signed over raw UTF-8; a server that signs the escaped form
    (specs/08 §4) still verifies, and a wrong signature still fails."""
    _, mac = sn._derive_keys("interop-secret-value-32-bytes-xx", "interop-salt")
    payload = {"node_id": "zürich-1"}
    env = {"id": "fixedid", "type": "auth", "timestamp": 1700000000.0, "payload": payload}
    for canon in (sn._canonical(payload), sn._canonical(payload, ascii_escape=True)):
        env["signature"] = sn._sign(mac, "fixedid", "auth", "1700000000.0", canon)
        assert sn._verify_sig(mac, env)
    env["signature"] = "0" * 64
    assert not sn._verify_sig(mac, env)


def test_client_refuses_a_replayed_or_stale_server_message():
    """The agent applies replay protection to what it receives, as the gateway does: a server
    message sent again, or far outside the window, is refused although its signature is valid."""
    import time
    from wolfgang.plugins import smcp_native as s
    c = s.SMCPClient(s.SMCPConfig())
    msg = {"id": "m-1", "type": "tool_result", "timestamp": float(int(time.time()))}
    c._check_replay(msg)
    with pytest.raises(RuntimeError, match="replayed id"):
        c._check_replay(dict(msg))
    with pytest.raises(RuntimeError, match="window"):
        c._check_replay({"id": "m-2", "timestamp": time.time() - 3600})
    with pytest.raises(RuntimeError, match="without an id"):
        c._check_replay({"timestamp": time.time()})
    c._check_replay({"id": "m-3", "timestamp": time.time() - 120})    # clock skew between machines is tolerated
