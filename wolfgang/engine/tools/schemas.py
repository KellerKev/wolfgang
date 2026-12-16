"""Per-backend tool-schema builders.

Pure functions: they take a ToolRegistry plus a generic ``tool_gate`` predicate
(name -> visible?) and the MCP tool specs, and emit the wire schema each backend
expects. Provider plugins contribute their own Agent-API name mappings via
``server_tool_map``. app.py keeps thin make_tool_schema / make_agent_tool_schema
wrappers that build the gate (from _disabled_tools()) and supply those inputs.
"""
from __future__ import annotations

from typing import Any, Callable

from wolfgang.core.registry import ToolRegistry

# A tool gate decides whether a tool is advertised this turn: name -> visible?
ToolGate = Callable[[str], bool]

# Map core tool names -> Agent API server tool types. Provider plugins extend
# this with their own entries via the ``server_tool_map`` argument (e.g. the
# A provider plugin contributes its server-tool name map.
# "ls" is intentionally absent (the server has no ls tool; use bash).
OUR_TO_SERVER = {
    "bash": "bash",
    "read": "read",
    "write": "write",
    "edit": "edit",
    "glob": "glob",
    "grep": "grep",
    "web_search": "web_search",
    "enter_plan_mode": "enter_plan_mode",
    "exit_plan_mode": "exit_plan_mode",
    "ask_user_question": "ask_user_question",
    "memory_write": "generic",
    "recall": "generic",
    "forget": "generic",
}

# Server-side task/skill tools advertised on the Agent API (schemas known to the server).
AGENT_TASK_TOOLS = ["task", "task_create", "task_list", "task_get", "task_update"]


def _json_properties(params: dict[str, str]) -> tuple[dict[str, Any], list[str]]:
    """Turn wolfgang's compact "type" / "type?" param spec into JSON-schema
    properties + a required list."""
    properties: dict[str, Any] = {}
    required: list[str] = []
    for param_name, param_type in (params or {}).items():
        is_optional = param_type.endswith("?")
        base_type = param_type.rstrip("?")
        properties[param_name] = {"type": base_type}
        if not is_optional:
            required.append(param_name)
    return properties, required


def _allow_all(_name: str) -> bool:
    return True


def build_rest_schema(
    registry: ToolRegistry,
    *,
    tool_gate: ToolGate | None = None,
    mcp_specs: list[dict] | None = None,
) -> list[dict]:
    """REST inference API: full generic tool_specs + MCP tools."""
    gate = tool_gate or _allow_all
    result: list[dict] = []
    for spec in registry.list_specs():
        if not gate(spec.name):
            continue
        properties, required = _json_properties(spec.input_schema or {})
        result.append({
            "tool_spec": {
                "type": "generic",
                "name": spec.name,
                "description": spec.description,
                "input_schema": {"type": "object", "properties": properties},
                "required": required,
            }
        })
    for spec in mcp_specs or []:
        result.append({"tool_spec": spec})
    return result


def build_agent_schema(
    registry: ToolRegistry,
    *,
    tool_gate: ToolGate | None = None,
    mcp_specs: list[dict] | None = None,
    server_tool_map: dict[str, str] | None = None,
) -> list[dict]:
    """Agent API: built-in tools are {type, name} (server has schema);
    MCP tools are full generic specs; task/skill tools are server-side.

    ``server_tool_map`` extends the core OUR_TO_SERVER map with provider-plugin
    entries (e.g. a plugin's local tool -> server tool name)."""
    gate = tool_gate or _allow_all
    name_map = {**OUR_TO_SERVER, **(server_tool_map or {})}
    result: list[dict] = []
    for spec in registry.list_specs():
        if not gate(spec.name):
            continue
        server_type = name_map.get(spec.name)
        if server_type:
            result.append({"tool_spec": {"type": server_type, "name": spec.name}})

    for spec in mcp_specs or []:
        result.append({"tool_spec": spec})

    for tool_name in AGENT_TASK_TOOLS:
        result.append({"tool_spec": {"type": tool_name, "name": tool_name}})

    result.append({"tool_spec": {"type": "skill", "name": "skill"}})
    return result


def build_openai_schema(registry: ToolRegistry, *, tool_gate: ToolGate | None = None) -> list[dict]:
    """OpenAI-compatible function-calling schema (local / OpenAI / Anthropic-compat)."""
    gate = tool_gate or _allow_all
    tools: list[dict] = []
    for spec in registry.list_specs():
        if not gate(spec.name):
            continue
        properties, required = _json_properties(spec.input_schema or {})
        tools.append({
            "type": "function",
            "function": {
                "name": spec.name,
                "description": spec.description,
                "parameters": {
                    "type": "object",
                    "properties": properties,
                    "required": required,
                },
            },
        })
    return tools
