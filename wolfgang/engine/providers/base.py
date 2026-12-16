"""Provider interface unifying wolfgang's model backends.

generate() keeps the exact call signature the legacy call_* functions use so
providers are drop-in: cancel_flag is a 1-element list ([False]; set [0]=True to
abort mid-stream) and render_queue carries ("text"|"thinking"|"tool"|"done",
payload) events for the live renderer. Returns a dict
{content: [...blocks...], usage: {...}, stop_reason: "tool_use"|"end_turn"}.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Callable

from wolfgang.core.registry import ToolRegistry


class Provider(ABC):
    name: str = "provider"

    # Provider-declared capabilities (feeds RouteContext.capabilities), e.g.
    # {"agent_compat", "tools"}. Used by registry routing predicates.
    capabilities: frozenset[str] = frozenset()

    def owned_tools(self) -> frozenset[str]:
        """Tool names this provider/plugin contributes; hidden when inactive."""
        return frozenset()

    def server_tool_map(self) -> dict[str, str]:
        """Agent-API name mappings this provider contributes (OUR_TO_SERVER
        fragments). Empty for most providers."""
        return {}

    @abstractmethod
    def generate(
        self,
        messages: list[dict],
        system_prompt: str,
        *,
        stream_callback=None,
        cancel_flag: list[bool] | None = None,
        render_queue: Any = None,
    ) -> dict:
        ...

    @abstractmethod
    def tool_schema(
        self,
        registry: ToolRegistry,
        *,
        tool_gate: Callable[[str], bool] | None = None,
        mcp_specs: list[dict] | None = None,
    ) -> list[dict]:
        ...
