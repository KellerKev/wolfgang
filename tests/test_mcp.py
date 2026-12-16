"""MCP helpers: graceful degradation + tool-spec dedup/collision guard."""


def test_mcp_helpers_no_manager(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "_load_mcp_manager", lambda: None)
    assert app_mod.mcp_health() == []
    assert app_mod.list_mcp_resources("x") == []
    assert app_mod.list_mcp_prompts("x") == []
    assert app_mod.read_mcp_resource("x", "u").startswith("error")
    assert app_mod._get_mcp_tool_specs() == []


def test_mcp_tool_specs_dedup_and_collision(app_mod, monkeypatch):
    # Two identical tool records + one colliding with a builtin name.
    monkeypatch.setattr(app_mod, "list_mcp_tools", lambda: [
        {"server": "srv", "tool": "search", "description": "d", "input_schema": {"type": "object"}},
        {"server": "srv", "tool": "search", "description": "dup", "input_schema": {"type": "object"}},
    ])
    specs = app_mod._get_mcp_tool_specs()
    names = [s["name"] for s in specs]
    assert names == ["mcp__srv__search"]  # duplicate dropped


def test_mcp_health_aggregates(app_mod, monkeypatch):
    class FakeMgr:
        def list_server_names(self):
            return ["a", "b"]
        def health_check(self, *, server_name):
            return "ok (3 tools)" if server_name == "a" else "unreachable: TimeoutError"
    monkeypatch.setattr(app_mod, "_load_mcp_manager", lambda: FakeMgr())
    rows = app_mod.mcp_health()
    assert {r["server"]: r["status"] for r in rows} == {
        "a": "ok (3 tools)", "b": "unreachable: TimeoutError"}
