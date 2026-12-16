"""Generic provider registry + routing.

Providers (built-in or plugin-supplied) register a ProviderRegistration that
declares a routing predicate, a priority, and an availability check. select()
picks the highest-priority available provider whose predicate matches the
RouteContext, falling back to the registered default. This keeps provider
selection data-driven so a third party can add an inference provider without
editing app.py — they just call PROVIDER_REGISTRY.register(...).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from wolfgang.engine.providers.base import Provider


@dataclass(frozen=True)
class RouteContext:
    """Provider-agnostic routing inputs computed by app.route_inference."""
    model_name: str = ""
    is_custom: bool = False
    api_mode: str = "rest"  # "agent" | "rest"
    capabilities: frozenset[str] = field(default_factory=frozenset)


def _never(_ctx: RouteContext) -> bool:
    return False


def _always() -> bool:
    return True


@dataclass(frozen=True)
class ProviderRegistration:
    name: str
    factory: Callable[[], Provider]          # zero-arg, lazy construction
    matches: Callable[[RouteContext], bool] = _never
    priority: int = 0                          # higher wins on ties
    available: Callable[[], bool] = _always    # SDK/import/connection guard
    default: bool = False                      # the fall-through provider


class ProviderRegistry:
    def __init__(self) -> None:
        self._regs: dict[str, ProviderRegistration] = {}
        self._default: ProviderRegistration | None = None

    def register(self, reg: ProviderRegistration) -> None:
        self._regs[reg.name] = reg
        if reg.default:
            self._default = reg

    def unregister(self, name: str) -> None:
        reg = self._regs.pop(name, None)
        if reg is not None and self._default is reg:
            self._default = None

    def clear(self) -> None:
        self._regs.clear()
        self._default = None

    def list(self) -> list[ProviderRegistration]:
        return list(self._regs.values())

    def select(self, ctx: RouteContext) -> Provider:
        candidates = [
            r for r in self._regs.values() if r.available() and r.matches(ctx)
        ]
        if candidates:
            return max(candidates, key=lambda r: r.priority).factory()
        if self._default is not None and self._default.available():
            return self._default.factory()
        raise RuntimeError(
            "no inference provider available for routing — configure a model "
            "or install a provider plugin"
        )


# Process-wide singleton.
PROVIDER_REGISTRY = ProviderRegistry()
