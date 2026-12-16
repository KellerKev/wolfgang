"""smcp transport + separate smcp management (mocked client — no network)."""
import json
from types import SimpleNamespace

import pytest

from wolfgang.plugins import smcp_transport as st


# --- fake smcp client/config -------------------------------------------------

class FakeConfig:
    def __init__(self):
        self.server_url = "ws://x"
        self.api_key = "k"
        self.secret_key = "s"
        self.jwt_secret = "j"
        self.node_id = "n"
        self.mode = "simple"


class FakeClient:
    last = {}

    def __init__(self, config):
        self.config = config
        self.capabilities = {
            "echo": {"description": "Echo a message", "parameters": {"message": {"type": "string"}}},
            "calc": {"description": "Add", "parameters": {"a": {"type": "number"}}},
        }

    async def connect(self):
        FakeClient.last["url"] = self.config.server_url

    async def disconnect(self):
        pass

    async def invoke_tool(self, name, **params):
        return {"tool": name, "params": params}


@pytest.fixture
def fake_smcp(monkeypatch):
    monkeypatch.setattr(st, "_load_smcp", lambda path: (FakeClient, FakeConfig))
    return st


def _server(**kw):
    base = dict(name="sec", type="smcp", url="ws://localhost:8799", mode="simple",
                api_key="demo", secret_key=None, jwt_secret=None, node_id=None, smcp_path="/tmp/smcp")
    base.update(kw)
    return SimpleNamespace(**base)


# --- transport-level ---------------------------------------------------------

def test_list_tools_maps_capabilities(fake_smcp):
    tools = st.list_tools(_server())
    assert {t["name"] for t in tools} == {"echo", "calc"}
    echo = next(t for t in tools if t["name"] == "echo")
    assert echo["description"] == "Echo a message"
    assert echo["input_schema"] == {"message": {"type": "string"}}
    assert FakeClient.last["url"] == "ws://localhost:8799"


def test_call_tool_invokes_and_formats(fake_smcp):
    assert json.loads(st.call_tool(_server(), "echo", {"message": "hi"})) == {
        "tool": "echo", "params": {"message": "hi"}}


def test_health_ok(fake_smcp):
    assert st.health(_server()) == "ok (2 tools)"


def test_graceful_when_not_importable(monkeypatch):
    monkeypatch.setattr(st, "_load_smcp", lambda path: None)
    assert st.list_tools(_server()) == []
    assert st.call_tool(_server(), "echo", {}).startswith("error: smcp not importable")
    assert "not importable" in st.health(_server())


# --- app-level separate smcp management -------------------------------------

def _wire_app(app_mod, tmp_path, monkeypatch):
    monkeypatch.setattr(app_mod, "WOLFGANG_HOME", tmp_path, raising=False)
    monkeypatch.setattr(app_mod, "_wolfgang_config", {"default_model": "x", "custom_models": []}, raising=False)
    monkeypatch.setattr(st, "_load_smcp", lambda path: (FakeClient, FakeConfig))


def test_add_list_remove(app_mod, tmp_path, monkeypatch):
    _wire_app(app_mod, tmp_path, monkeypatch)
    app_mod.smcp_add_server("sec", "ws://localhost:8799", mode="simple", api_key="demo")
    rows = app_mod.list_smcp_servers()
    assert rows and rows[0]["name"] == "sec" and rows[0]["mode"] == "simple"
    # config persisted under its OWN file (not mcp.json)
    cfg = json.loads((tmp_path / "extensions" / "smcp.json").read_text())
    assert cfg["smcpServers"]["sec"]["url"] == "ws://localhost:8799"
    assert app_mod.smcp_remove_server("sec") is True
    assert app_mod.list_smcp_servers() == []


def test_smcp_tools_and_specs(app_mod, tmp_path, monkeypatch):
    _wire_app(app_mod, tmp_path, monkeypatch)
    app_mod.smcp_add_server("sec", "ws://localhost:8799", api_key="demo")
    tools = app_mod.smcp_list_tools()
    assert {t["tool"] for t in tools} == {"echo", "calc"}
    specs = {s["name"] for s in app_mod._get_smcp_tool_specs()}
    assert specs == {"smcp__sec__echo", "smcp__sec__calc"}


def test_smcp_dispatch_via_run_tool(app_mod, tmp_path, monkeypatch):
    _wire_app(app_mod, tmp_path, monkeypatch)
    # smcp tools are now permission-gated; approve for this test.
    monkeypatch.setattr(app_mod, "_approval_handler", lambda *a, **k: "allow_once", raising=False)
    app_mod.smcp_add_server("sec", "ws://localhost:8799", api_key="demo")
    out = app_mod.run_tool("smcp__sec__echo", {"message": "hi"})
    assert json.loads(out) == {"tool": "echo", "params": {"message": "hi"}}
    # unknown server degrades clearly
    assert app_mod.run_tool("smcp__nope__x", {}).startswith("error: unknown smcp server")


def test_smcp_tools_reach_openai_schema(app_mod, tmp_path, monkeypatch):
    _wire_app(app_mod, tmp_path, monkeypatch)
    app_mod.smcp_add_server("sec", "ws://localhost:8799", api_key="demo")
    openai = app_mod._generic_specs_as_openai(app_mod._get_smcp_tool_specs())
    names = {t["function"]["name"] for t in openai}
    assert "smcp__sec__echo" in names
    assert openai[0]["type"] == "function"


def test_smcp_separate_from_mcp_config(app_mod, tmp_path, monkeypatch):
    # smcp config must NOT live in mcp.json's mcpServers.
    _wire_app(app_mod, tmp_path, monkeypatch)
    app_mod.smcp_add_server("sec", "ws://localhost:8799")
    mcp_json = tmp_path / "extensions" / "mcp.json"
    assert not mcp_json.exists() or "sec" not in json.loads(mcp_json.read_text()).get("mcpServers", {})
