"""Provider framework: the registry + routing abstraction over inference
backends. Concrete providers live in plugins (plugins/openai_compat,
wolfgang/plugins/<name>) and register themselves via the plugin host; the engine
itself ships no providers.

register_builtins() currently registers the OpenAI-compatible floor at import as
a transitional fallback; once openai_compat is fully a plugin (no engine floor)
this becomes a no-op.
"""
from __future__ import annotations

from wolfgang.engine.providers.registry import (
    PROVIDER_REGISTRY,
    ProviderRegistration,
    ProviderRegistry,
    RouteContext,
)


def register_builtins(registry: ProviderRegistry = PROVIDER_REGISTRY) -> None:
    """Register the bundled default provider by delegating to the openai_compat
    plugin. The engine ships no provider classes of its own; this just wires the
    bundled default/floor and is idempotent. Import-guarded (lazy) so importing
    the engine never forces a plugin import. No-op if the plugin is unavailable."""
    try:
        import wolfgang.plugins.openai_compat as _oai
        _oai.register(registry)
    except Exception as e:
        import logging
        logging.getLogger("wolfgang").info("default provider plugin unavailable: %s", e)


__all__ = [
    "PROVIDER_REGISTRY",
    "ProviderRegistration",
    "ProviderRegistry",
    "RouteContext",
    "register_builtins",
]
