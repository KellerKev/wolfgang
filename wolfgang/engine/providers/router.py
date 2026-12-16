"""Select the provider for the current model/API mode.

Thin back-compat shim over the provider registry: app.route_inference still passes
the legacy booleans (is_custom / use_agent / is_agent_compat), which we map onto
a RouteContext and hand to PROVIDER_REGISTRY.select(). New code can build a
RouteContext directly and call the registry.
"""
from __future__ import annotations

from wolfgang.engine.providers.base import Provider
from wolfgang.engine.providers.registry import PROVIDER_REGISTRY, RouteContext


def select_provider(*, is_custom: bool, use_agent: bool, is_agent_compat: bool,
                    model_name: str = "") -> Provider:
    ctx = RouteContext(
        model_name=model_name,
        is_custom=is_custom,
        api_mode="agent" if use_agent else "rest",
        capabilities=frozenset({"agent_compat"}) if is_agent_compat else frozenset(),
    )
    return PROVIDER_REGISTRY.select(ctx)
