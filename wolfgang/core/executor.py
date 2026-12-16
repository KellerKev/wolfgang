from __future__ import annotations

from typing import Any, Callable

from wolfgang.core.registry import ToolRegistry


# A permission gate returns an error string to short-circuit execution, or None
# to allow the tool to proceed (it may perform side effects like caching grants).
PermissionGate = Callable[[str, dict[str, Any]], str | None]
# A pre-tool gate (user-configured hooks) returns (error_str | None, args): an
# error string denies the call; args may be replaced (modify). It runs BEFORE
# the permission gate so a hook deny never reaches the approval prompt, and it
# can never auto-approve — allowing just falls through to the gate.
PreToolGate = Callable[[str, dict[str, Any]], tuple[str | None, dict[str, Any]]]
# A special router handles tools that don't dispatch through the registry
# (task management, skills, MCP bridge). Returns a result string, or None to
# continue with normal dispatch.
SpecialRouter = Callable[[str, dict[str, Any]], str | None]


class ToolExecutor:
    """Owns the tool-execution control flow.

    The skeleton lives here; the policy pieces (special routing, plan-mode
    state, permission/approval gating, argument preparation) are injected as
    callables so this class never imports `app` and so app-module state mutated
    through app's setters (e.g. plan mode) is observed at call time.

    Order mirrors the legacy run_tool():
      special routing -> server→local name map -> plan-mode block ->
      pre-tool gate (user hooks) -> permission gate -> unknown-tool check ->
      arg prep -> dispatch.
    """

    def __init__(
        self,
        registry: ToolRegistry,
        *,
        special_router: SpecialRouter | None = None,
        plan_mode_getter: Callable[[], bool] | None = None,
        plan_blocked_tools: tuple[str, ...] = ("bash", "write", "edit"),
        server_name_map: dict[str, str] | None = None,
        permission_gate: PermissionGate | None = None,
        pre_tool_gate: PreToolGate | None = None,
        prepare_args: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        disabled_tools: Callable[[], set[str]] | None = None,
    ) -> None:
        self._registry = registry
        self._special_router = special_router
        self._plan_mode_getter = plan_mode_getter
        self._plan_blocked = tuple(plan_blocked_tools)
        self._server_name_map = dict(server_name_map or {})
        self._permission_gate = permission_gate
        self._pre_tool_gate = pre_tool_gate
        self._prepare_args = prepare_args
        self._disabled_tools = disabled_tools

    def execute(self, name: str, args: dict[str, Any]) -> str:
        # Sandbox-profile tool disablement — checked before anything else so a
        # disabled tool can't be reached via special routing either.
        if self._disabled_tools is not None:
            disabled = self._disabled_tools()
            if disabled and (name in disabled or self._server_name_map.get(name, name) in disabled):
                return f"error: {name} disabled by sandbox profile"

        # External tool calls (MCP/SMCP) are side-effecting and reach the network,
        # so they are subject to the plan-mode block and the gates BEFORE special
        # routing — they must not bypass safety via the special path.
        if name.startswith(("mcp__", "smcp__")):
            if self._plan_mode_getter is not None and self._plan_mode_getter():
                return f"error: {name} blocked in plan mode. Exit plan mode first."
            if self._pre_tool_gate is not None:
                err, args = self._pre_tool_gate(name, args)
                if err is not None:
                    return err
            if self._permission_gate is not None:
                err = self._permission_gate(name, args)
                if err is not None:
                    return err

        # 1. Special tools (task*/skill/mcp/smcp) bypass name-map + the second gate.
        if self._special_router is not None:
            routed = self._special_router(name, args)
            if routed is not None:
                return routed

        # 2. Server tool name -> our local tool name.
        local_name = self._server_name_map.get(name, name)

        # 3. Plan-mode hard block (read at call time so TUI toggles take effect).
        if (
            self._plan_mode_getter is not None
            and self._plan_mode_getter()
            and local_name in self._plan_blocked
        ):
            return f"error: {local_name} blocked in plan mode. Exit plan mode first."

        # 3.5. Pre-tool gate (user hooks) — after the plan-mode block (no
        # side-effecting hooks for hard-blocked calls), before the permission
        # gate (a hook deny must never reach the approval prompt; a hook can
        # deny or modify but never auto-approve).
        if self._pre_tool_gate is not None:
            err, args = self._pre_tool_gate(local_name, args)
            if err is not None:
                return err

        # 4. Permission / approval gate — an error string short-circuits.
        if self._permission_gate is not None:
            err = self._permission_gate(local_name, args)
            if err is not None:
                return err

        # 5. Unknown tool.
        if not self._registry.has(local_name):
            return f"error: unknown tool: {name}"

        # 6. Argument preparation (param-name mapping, session refresh).
        if self._prepare_args is not None:
            args = self._prepare_args(local_name, args)

        # 7. Dispatch.
        try:
            return self._registry.handler(local_name)(args)
        except Exception as e:
            return f"error: {type(e).__name__}: {e}"
