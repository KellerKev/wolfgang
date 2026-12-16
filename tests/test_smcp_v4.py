"""SMCP 4.0 in Wolfgang's native client (OAA specs/08 profile version 2, SMCP §10).

Against a stand-in server made from the SMCP reference module. Held to:
- a configured server key is the only one accepted, and nothing is sent to another;
- without a key and without a shared secret, the first server key is pinned, and a later server with
  another key is refused; once pinned, version 3 is not spoken with that server any more;
- Wolfgang proves its own key, which a server can register;
- with a shared secret and nothing pinned, version 3 is used as before.
"""
import asyncio
import json

import pytest

from wolfgang.plugins import smcp_native as sn
from wolfgang.plugins.smcp_native import _v4 as v4
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(sn, "_wolfgang_home", lambda: tmp_path)
    return tmp_path


def _serve(server_key, *, require_key=None, seen=None):
    """A 4.0 server: auth (api_key "k", or the registered client key alone), discovery, add."""
    import websockets

    async def handler(ws):
        hello = json.loads(await ws.recv())
        if not v4.is_v4_hello(hello):
            await ws.send(json.dumps(v4.plain_envelope("error", {"error": "This node requires SMCP 4.0"})))
            return
        answer, sess = v4.server_answer(server_key, "stub", hello["payload"])
        await ws.send(json.dumps(v4.plain_envelope("handshake", answer)))
        async for raw in ws:
            try:
                _, t, p = sess.unwrap(json.loads(raw))
                p = sess.verify_client(p, pinned=[require_key] if require_key else None)
            except v4.V4Error as e:
                await ws.send(json.dumps(v4.plain_envelope("error", {"error": str(e)})))
                return
            if seen is not None:
                seen.append((t, p, sess.client_key))
            if t == "auth":
                ok = p.get("api_key") == "k" or (not p and sess.client_key and sess.client_key == require_key)
                reply = ("auth", {"status": "success", "token": "tok"}) if ok else ("error", {"error": "Authentication failed"})
            elif t == "capability_discovery":
                reply = ("capability_discovery", {"capabilities": {"add": {"description": "a+b", "parameters": {}}}})
            else:
                reply = ("tool_response", {"tool_name": p["tool_name"], "result": p["parameters"]["a"] + p["parameters"]["b"]})
            await ws.send(json.dumps(sess.wrap(*reply)))
    return handler


def _call(handler, port=0, **cfg):
    import websockets

    async def go():
        async with websockets.serve(handler, "127.0.0.1", port) as srv:
            bound = srv.sockets[0].getsockname()[1]
            c = sn.SMCPConfig()
            c.server_url, c.node_id = f"ws://127.0.0.1:{bound}", "wolfgang"
            for k, v in cfg.items():
                setattr(c, k, v)
            client = sn.SMCPClient(c)
            await client.connect()
            try:
                return client, await client.invoke_tool("add", a=2, b=3)
            finally:
                await client.disconnect()
    return asyncio.run(go())


def test_a_configured_server_key_is_the_only_one_accepted(home):
    key = Ed25519PrivateKey.generate()
    client, r = _call(_serve(key), api_key="k", server_key=v4.public_hex(key))
    assert r == 5 and client._session.server_key == v4.public_hex(key) and set(client.capabilities) == {"add"}
    with pytest.raises(RuntimeError, match="pinned"):
        _call(_serve(Ed25519PrivateKey.generate()), api_key="k", server_key=v4.public_hex(key))


def test_without_a_secret_the_first_key_is_pinned_and_held(home):
    import socket
    sock = socket.socket(); sock.bind(("127.0.0.1", 0)); port = sock.getsockname()[1]; sock.close()
    key = Ed25519PrivateKey.generate()
    client, r = _call(_serve(key), port, api_key="k")
    assert r == 5
    store = json.loads((home / "smcp_server_keys.json").read_text())
    assert list(store.values()) == [v4.public_hex(key)]
    assert oct((home / "smcp_server_keys.json").stat().st_mode & 0o777) == "0o600"
    # another server answering on that address now is refused, secret or not (no step back to 3)
    with pytest.raises(RuntimeError, match="pinned"):
        _call(_serve(Ed25519PrivateKey.generate()), port, api_key="k", secret_key="x" * 40)


def test_wolfgang_proves_its_own_key_and_a_server_can_know_it_by_that(home):
    me = sn.identity_public_key()
    assert len(me) == 64 and oct((home / "smcp_identity.key").stat().st_mode & 0o777) == "0o600"
    key, seen = Ed25519PrivateKey.generate(), []
    _, r = _call(_serve(key, require_key=me, seen=seen), server_key=v4.public_hex(key))   # no api_key at all
    assert r == 5 and seen[0][0] == "auth" and seen[0][1] == {} and seen[0][2] == me
    # a server that registered another key for this client refuses it, and says why
    with pytest.raises(RuntimeError, match="registered"):
        _call(_serve(key, require_key="ab" * 32), api_key="k", server_key=v4.public_hex(key))


def test_a_server_without_version_4_and_no_secret_is_explained(home):
    import websockets

    async def v3_only(ws):
        await ws.recv()
        await ws.send(json.dumps({"id": "x", "type": "error", "timestamp": 0.0, "payload": {"error": "Invalid signature"},
                                  "encrypted": False, "signature": "00"}))
    with pytest.raises(RuntimeError, match="set secret_key"):
        _call(v3_only, api_key="k")


def test_with_a_secret_and_nothing_pinned_version_3_is_used(home, monkeypatch):
    # the version 3 path begins with key derivation; stop there
    monkeypatch.setattr(sn, "_derive_keys", lambda *a: (_ for _ in ()).throw(RuntimeError("v3 path")))
    with pytest.raises(RuntimeError, match="v3 path"):
        _call(_serve(Ed25519PrivateKey.generate()), api_key="k", secret_key="s" * 40)


def test_smcp_add_takes_server_key_and_the_other_settings(tmp_path, monkeypatch):
    from wolfgang import app as app_mod
    monkeypatch.setattr(app_mod, "_smcp_config_path", lambda: tmp_path / "smcp.json")
    name, url, kw = app_mod.parse_smcp_add_args(["malgra", "wss://gw.example:8767", "api_key=a",
                                                 "server_key=" + "cd" * 32, "kdf_salt=salt-value-16chars"])
    app_mod.smcp_add_server(name, url, **kw)
    entry = json.loads((tmp_path / "smcp.json").read_text())["smcpServers"]["malgra"]
    assert entry["server_key"] == "cd" * 32 and entry["kdf_salt"] == "salt-value-16chars"
    assert app_mod._smcp_server_obj("malgra", entry).server_key == "cd" * 32
