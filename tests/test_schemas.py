"""schema builders extracted to wolfgang/engine/tools/schemas.py.

Snapshot the wire shapes so the extraction is provably non-regressive and
future edits are caught.
"""
from wolfgang.engine.tools.schemas import (
    build_rest_schema,
    build_agent_schema,
    build_openai_schema,
)
from wolfgang.core.registry import ToolRegistry, ToolSpec


def _fixture_registry():
    reg = ToolRegistry()
    reg.register(ToolSpec("read", "Read a file", {"path": "string", "limit": "integer?"}), lambda a: "")
    reg.register(ToolSpec("db_query", "Run SQL", {"sql": "string"}), lambda a: "")
    return reg


def _gate_hiding(*hidden):
    blocked = set(hidden)
    return lambda name: name not in blocked


def test_rest_schema_shape_and_gating():
    reg = _fixture_registry()
    off = build_rest_schema(reg, tool_gate=_gate_hiding("db_query"), mcp_specs=[])
    assert [t["tool_spec"]["name"] for t in off] == ["read"]
    spec = off[0]["tool_spec"]
    assert spec["type"] == "generic"
    assert spec["input_schema"]["properties"]["path"] == {"type": "string"}
    assert spec["required"] == ["path"]  # limit is optional

    on = build_rest_schema(reg, mcp_specs=[])  # no gate -> everything visible
    assert {t["tool_spec"]["name"] for t in on} == {"read", "db_query"}


def test_rest_schema_includes_mcp_specs():
    reg = _fixture_registry()
    mcp = [{"type": "generic", "name": "mcp__srv__do"}]
    out = build_rest_schema(reg, mcp_specs=mcp)
    assert {"type": "generic", "name": "mcp__srv__do"} in [t["tool_spec"] for t in out]


def test_agent_schema_maps_server_types_and_appends_task_skill():
    reg = _fixture_registry()
    out = build_agent_schema(
        reg, mcp_specs=[],
        server_tool_map={"db_query": "db_query_exec"},
    )
    by_name = {t["tool_spec"]["name"]: t["tool_spec"] for t in out}
    assert by_name["read"]["type"] == "read"
    assert by_name["db_query"]["type"] == "db_query_exec"
    # server-side task + skill tools appended
    assert "task" in by_name and "skill" in by_name


def test_openai_schema_function_shape():
    reg = _fixture_registry()
    out = build_openai_schema(reg)
    fn = out[0]["function"]
    assert out[0]["type"] == "function"
    assert fn["name"] == "read"
    assert fn["parameters"]["required"] == ["path"]


def test_app_wrappers_match_builders(app_mod):
    # The thin app wrappers must equal calling the builders directly.
    direct = build_rest_schema(
        app_mod.REGISTRY,
        tool_gate=app_mod.make_tool_gate(),
        mcp_specs=app_mod._get_mcp_tool_specs() + app_mod._get_smcp_tool_specs(),
    )
    assert app_mod.make_tool_schema() == direct
