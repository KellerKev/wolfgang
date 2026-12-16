from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable


ToolHandler = Callable[[dict[str, Any]], str]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any] | None = None


class ToolRegistry:
    def __init__(self) -> None:
        self._specs: dict[str, ToolSpec] = {}
        self._handlers: dict[str, ToolHandler] = {}

    def register(self, spec: ToolSpec, handler: ToolHandler) -> None:
        self._specs[spec.name] = spec
        self._handlers[spec.name] = handler

    def has(self, name: str) -> bool:
        return name in self._handlers

    def spec(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def handler(self, name: str) -> ToolHandler | None:
        return self._handlers.get(name)

    def list_specs(self) -> list[ToolSpec]:
        return list(self._specs.values())
