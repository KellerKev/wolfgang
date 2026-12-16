"""Build a ToolRegistry from wolfgang's builtin tool definitions.

The handler functions live in app.py for now (they close over app-module
state), so this module takes them as data — (name, description, params,
handler) tuples — and registers them onto the shared core.registry.ToolRegistry.
This adopts the previously-unused registry abstraction as the real tool catalog
without forcing a circular import or moving every handler at once.
"""
from __future__ import annotations

from typing import Any, Callable, Iterable

from wolfgang.core.registry import ToolRegistry, ToolSpec


def build_registry(
    tool_items: Iterable[tuple[str, str, dict[str, Any], Callable[[dict], str]]],
) -> ToolRegistry:
    """Register (name, description, params, handler) tuples onto a fresh registry.

    Insertion order is preserved, which keeps tool-schema ordering identical to
    the legacy TOOLS-dict iteration.
    """
    registry = ToolRegistry()
    for name, description, params, handler in tool_items:
        registry.register(
            ToolSpec(name=name, description=description, input_schema=params or {}),
            handler,
        )
    return registry
