"""Native canonical SMCP client — offline, real Fernet + HMAC envelope.

An in-process `MockSMCPServer` runs malgra's server state machine (verify the
client's HMAC signature, Fernet-decrypt each request, issue a JWT at auth, return
caps + tool results). A fake `websockets.connect` feeds it, so the full
handshake → auth → discovery → tool_invoke flow is exercised with no network.
"""
import json
from types import SimpleNamespace

import pytest

from wolfgang.plugins import smcp_native as sn
from wolfgang.plugins import smcp_transport as st


# --- in-process canonical SMCP server ---------------------------------------

class MockSMCPServer:
    def __init__(self, secret="my_secret_key_2024", api_key="demo_key_123"):
        self.secret = secret
        self.api_key = api_key
        self.fernet, self.mac_key = sn._derive_keys(secret)
        self.token = "jwt-session-token"
        self.signatures = []
        self.tokens_seen = []
        self.caps = {
            "calculator": {"name": "calculator", "description": "Basic math",
                           "parameters": {"operation": {"type": "string"},
                                          "a": {"type": "number"}, "b": {"type": "number"}},
                           "auth_required": True},
            "reverse_string": {"name": "reverse_string", "description": "Reverse text",
                               "parameters": {"text": {"type": "string"}}},
        }

    def handle(self, raw: str) -> str:
        env = json.loads(raw)
        mid, mtype = env["id"], env["type"]
        # every inbound message must carry a valid payload-bound HMAC-SHA256 signature (v2)
        assert sn._verify_sig(self.mac_key, env), "client signature mismatch"
        self.signatures.append(env["signature"])

        if mtype == "handshake":
            # v3 mutual auth: echo the client's handshake nonce in the signed response.
            client_nonce = (env.get("payload") or {}).get("nonce", "")
            return self._resp("handshake", {"node_id": "malgra", "protocol_version": "3.0",
                                            "capabilities_count": len(self.caps),
                                            "encryption_enabled": True,
                                            "client_nonce": client_nonce}, False)

        payload = sn._decrypt(self.fernet, env)
        if mtype == "auth":
            if payload.get("api_key") != self.api_key:
                return self._resp("error", {"error": "Authentication failed"}, True)
            return self._resp("auth", {"status": "success", "token": self.token, "expires_in": 3600}, True)

        # discovery + invoke require the issued JWT
        self.tokens_seen.append(payload.get("token"))
        if payload.get("token") != self.token:
            return self._resp("error", {"request_id": mid, "error": "Unauthorized"}, True)

        if mtype == "capability_discovery":
            return self._resp("capability_discovery", {"capabilities": self.caps}, True)
        if mtype == "tool_invoke":
            try:
                result = self._run_tool(payload["tool_name"], payload.get("parameters", {}))
            except Exception as e:
                return self._resp("error", {"request_id": mid, "error": str(e)}, True)
            return self._resp("tool_response",
                              {"tool_name": payload["tool_name"], "result": result, "status": "ok"}, True)
        return self._resp("error", {"error": f"unknown type {mtype}"}, True)

    def _run_tool(self, name, params):
        if name == "calculator":
            a, b, op = params["a"], params["b"], params["operation"]
            return {"add": a + b, "subtract": a - b, "multiply": a * b, "divide": a / b}[op]
        if name == "reverse_string":
            return params["text"][::-1]
        raise ValueError(f"unknown tool '{name}'")

    def _resp(self, mtype, payload, encrypt):
        return json.dumps(sn._envelope(self.mac_key, self.fernet, mtype, payload, encrypt))


class FakeWS:
    def __init__(self, server):
        self.server = server
        self._next = None

    async def send(self, raw):
        self._next = self.server.handle(raw)

    async def recv(self):
        return self._next

    async def close(self):
        pass


@pytest.fixture
def native_server(monkeypatch):
    """Wire smcp_native + smcp_transport to talk to an in-process MockSMCPServer."""
    server = MockSMCPServer()

    async def fake_connect(url, *a, **k):
        return FakeWS(server)

    monkeypatch.setattr(sn, "websockets", SimpleNamespace(connect=fake_connect))
    # force the transport to pick the native client (ignore any real smcp checkout)
    monkeypatch.setattr(st, "_load_smcp", lambda path: (sn.SMCPClient, sn.SMCPConfig))
    st._CACHE.clear()
    return server


def _server_obj(**kw):
    base = dict(name="malgra", type="smcp", url="ws://localhost:8767", mode="simple",
                api_key="demo_key_123", secret_key="my_secret_key_2024",
                jwt_secret=None, node_id=None, smcp_path=None)
    base.update(kw)
    return SimpleNamespace(**base)


# --- transport-driven (sync) round-trip via the native client ----------------

def test_list_tools_via_native(native_server):
    tools = st.list_tools(_server_obj())
    assert {t["name"] for t in tools} == {"calculator", "reverse_string"}
    calc = next(t for t in tools if t["name"] == "calculator")
    assert calc["input_schema"]["operation"] == {"type": "string"}


def test_invoke_calculator(native_server):
    out = st.call_tool(_server_obj(), "calculator", {"operation": "add", "a": 2, "b": 3})
    assert out == "5"  # _format_result stringifies the numeric result
    # the JWT issued at auth was carried into discovery + invoke
    assert native_server.tokens_seen and all(t == native_server.token for t in native_server.tokens_seen)


def test_reverse_string(native_server):
    assert st.call_tool(_server_obj(), "reverse_string", {"text": "abc"}) == "cba"


def test_every_message_is_signed(native_server):
    st.call_tool(_server_obj(), "calculator", {"operation": "multiply", "a": 4, "b": 5})
    # handshake + auth + discovery + invoke all signed and verified server-side
    assert len(native_server.signatures) >= 4


def test_unknown_tool_errors_cleanly(native_server):
    out = st.call_tool(_server_obj(), "nope", {})
    assert out.startswith("error: smcp call failed")
    assert "unknown tool" in out


def test_bad_api_key_degrades(native_server):
    # wrong api_key → auth fails → list_tools returns [] (no crash)
    assert st.list_tools(_server_obj(api_key="wrong")) == []
    assert st.health(_server_obj(api_key="wrong")).startswith("unreachable")


def test_missing_secret_key_degrades(native_server):
    # canonical protocol can't run without the Fernet secret
    assert st.list_tools(_server_obj(secret_key=None)) == []


def test_health_counts_tools(native_server):
    assert st.health(_server_obj()) == "ok (2 tools)"


# --- the real fallback wiring (no external smcp checkout present) -------------

def test_load_smcp_falls_back_to_native():
    st._CACHE.clear()
    loaded = st._load_smcp("/no/such/smcp/checkout")
    assert loaded == (sn.SMCPClient, sn.SMCPConfig)
    st._CACHE.clear()


# --- app-level config plumbing + end-to-end dispatch -------------------------

def test_parse_smcp_add_args(app_mod):
    # positional name+url+api_key, plus key=value extras (secret_key for malgra)
    name, url, kw = app_mod.parse_smcp_add_args(
        ["malgra", "ws://localhost:8767", "demo_key_123", "secret_key=s3cr3t", "node_id=n1"])
    assert (name, url) == ("malgra", "ws://localhost:8767")
    assert kw["api_key"] == "demo_key_123"
    assert kw["secret_key"] == "s3cr3t"
    assert kw["node_id"] == "n1"
    assert kw["mode"] == "simple"
    with pytest.raises(ValueError):
        app_mod.parse_smcp_add_args(["onlyname"])


def test_add_server_persists_secret_key(app_mod, tmp_path):
    app_mod.smcp_add_server("malgra", "ws://localhost:8767",
                            api_key="demo_key_123", secret_key="my_secret_key_2024", node_id="n1")
    cfg = json.loads((tmp_path / "extensions" / "smcp.json").read_text())
    entry = cfg["smcpServers"]["malgra"]
    assert entry["secret_key"] == "my_secret_key_2024"
    assert entry["api_key"] == "demo_key_123"
    assert entry["node_id"] == "n1"


def test_end_to_end_run_tool_via_native(app_mod, native_server, monkeypatch):
    # smcp tools are now permission-gated; approve for this test.
    monkeypatch.setattr(app_mod, "_approval_handler", lambda *a, **k: "allow_once", raising=False)
    app_mod.smcp_add_server("malgra", "ws://localhost:8767",
                            api_key="demo_key_123", secret_key="my_secret_key_2024")
    specs = {s["name"] for s in app_mod._get_smcp_tool_specs()}
    assert "smcp__malgra__calculator" in specs
    out = app_mod.run_tool("smcp__malgra__calculator", {"operation": "add", "a": 2, "b": 3})
    assert out == "5"
